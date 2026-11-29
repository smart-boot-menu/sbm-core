//! Guided install of Smart Boot Menu on an internal drive.
//!
//! One screen holds the choices and the plan they produce. Every change asks
//! `sbm-live` for a new preview at once. `sbm-cored` runs one installer job at
//! a time, so changes made while a preview runs collapse into one follow-up
//! request and stale results are dropped. Only the newest plan can be
//! installed, after a confirmation that remote clicks cannot give.

use std::fs;
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use sbm_runtime::ipc::{ClientRequest, ClientResponse, PowerAction};
use sbm_runtime::transact;
use serde_json::{Value, json};

use crate::fb::{Color, FontFace};
use crate::install_layout::{InstallLayout, size_label};
use crate::placement::{Esp, Settings, partition_name};
use crate::widgets::{Rect, Style, Ui, wrap};
use crate::{
    Action, BgResult, Modal, accent, amber, amber_bg, bg_canvas, border, green, red, text_dim,
    text_main, text_muted,
};

const PROGRESS: &str = "/run/sbm/install-progress";
const SHRINK_SIZES: [u64; 4] = [512, 1024, 2048, 4096];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Inspect,
    /// A preview for the choices of this generation.
    Preview(u64),
    Apply,
}

/// What to do with the selected drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Task {
    Install,
    Repair,
    Uninstall,
    RemovePartitions,
    Rollback,
    MakeRoom,
}

type FooterLeft<'a> = (&'a str, Style, Option<Action>);
type FooterRight = (String, Style, Option<Action>);

impl Task {
    fn operation(self) -> Option<&'static str> {
        match self {
            Self::Repair => Some("repair"),
            Self::Uninstall => Some("uninstall"),
            Self::RemovePartitions => Some("remove_partitions"),
            Self::Rollback => Some("rollback"),
            Self::Install | Self::MakeRoom => None,
        }
    }

    fn choice(self) -> (&'static str, &'static str) {
        match self {
            Self::Install => ("Install Smart Boot Menu", "Set up this drive"),
            Self::Repair => ("Repair boot entry", "Verify SBM and put it first"),
            Self::Uninstall => ("Uninstall", "Remove SBM; keep its partitions"),
            Self::RemovePartitions => (
                "Uninstall and remove partitions",
                "Also delete the partitions SBM created",
            ),
            Self::Rollback => ("Roll back the failed install", "Undo its partial changes"),
            Self::MakeRoom => ("Make room", "Shrink a partition"),
        }
    }

    /// Label of the button that asks for confirmation.
    fn verb(self) -> &'static str {
        match self {
            Self::Install => "Install Smart Boot Menu",
            Self::Repair => "Repair",
            Self::Uninstall => "Uninstall",
            Self::RemovePartitions => "Uninstall and remove partitions",
            Self::Rollback => "Roll back",
            Self::MakeRoom => "Shrink partition",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Msg {
    Disk(usize),
    Task(Task),
    Full(bool),
    CarryDevComponents,
    Esp(Esp),
    Region(Option<usize>),
    AtEnd(bool),
    ShrinkPartition(usize),
    ShrinkSize(u64),
    CheckShrink,
    /// Ask for confirmation of the current plan.
    Review,
    /// Apply a confirmed plan; carries the `apply` request.
    Apply(Value),
    Page(usize),
    Reinspect,
}

enum Stage {
    Loading,
    Unavailable(String),
    Editing,
    Applying,
    Done(String),
    Failed(String),
}

enum Plan {
    /// Nothing to preview for the current choices.
    Empty,
    Ready(Value),
    Failed(String),
}

struct Running {
    job: Job,
    started: Instant,
    since: SystemTime,
}

pub(crate) struct Installer {
    stage: Stage,
    disks: Vec<Value>,
    disk: usize,
    settings: Option<Settings>,
    allow_dev_components: bool,
    carry_dev_components: bool,
    task: Task,
    shrink_partition: usize,
    shrink_mib: u64,
    plan: Plan,
    /// Bumped whenever the choices change.
    generation: u64,
    /// The generation `plan` belongs to.
    shown: u64,
    running: Option<Running>,
    /// The newest preview request, sent when the running job ends.
    queued: Option<Value>,
    page: usize,
    /// Task and install type of the last apply, for the result screen.
    applied: (Task, bool),
}

fn disk_title(disk: &Value) -> String {
    disk["disk"]["identity"]["model"]
        .as_str()
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .unwrap_or("Internal drive")
        .to_owned()
}

fn disk_path(disk: &Value) -> &str {
    disk["disk"]["path"].as_str().unwrap_or_default()
}

fn disk_detail(disk: &Value) -> String {
    let size = disk["disk"]["identity"]["size_bytes"]
        .as_u64()
        .unwrap_or_default();
    format!(
        "{} · {}",
        size_label(size),
        disk_path(disk).trim_start_matches("/dev/")
    )
}

fn installed(disk: &Value) -> bool {
    disk["esps"]
        .as_array()
        .is_some_and(|esps| esps.iter().any(|esp| esp["installed"] == true))
}

fn tasks(disk: &Value) -> Vec<Task> {
    let mut tasks = if installed(disk) {
        vec![Task::Repair, Task::Uninstall, Task::RemovePartitions]
    } else {
        vec![Task::Install]
    };
    if disk["rollback_available"] == true {
        tasks.push(Task::Rollback);
    }
    tasks
}

fn default_task(disk: &Value) -> Task {
    if disk["rollback_available"] == true {
        Task::Rollback
    } else if installed(disk) {
        Task::Repair
    } else {
        Task::Install
    }
}

/// Partitions the guided resize can shrink, with a label for each.
fn shrinkable(disk: &Value) -> Vec<(String, String)> {
    let partitions = disk["partitions"].as_array().cloned().unwrap_or_default();
    disk["disk"]["children"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|child| crate::can_shrink(child))
        .filter_map(|child| {
            let guid = child["guid"].as_str()?;
            let part = partitions.iter().find(|p| {
                p["unique_guid"]
                    .as_str()
                    .is_some_and(|id| id.eq_ignore_ascii_case(guid))
            })?;
            let sectors = part["last_lba"].as_u64()? + 1 - part["first_lba"].as_u64()?;
            let sector = disk["disk"]["identity"]["logical_sector_size"]
                .as_u64()
                .unwrap_or(512);
            let detail = format!(
                "{} · {}",
                child["filesystem"].as_str().unwrap_or_default(),
                size_label(sectors.saturating_mul(sector))
            );
            Some((
                guid.to_owned(),
                format!("{}|{detail}", partition_name(part)),
            ))
        })
        .collect()
}

fn run(mut request: Value) -> Result<Value, String> {
    loop {
        match transact(&ClientRequest::InternalInstall { request }) {
            Ok(ClientResponse::InternalInstall { report }) => match report["state"].as_str() {
                Some("running") => {
                    thread::sleep(Duration::from_millis(80));
                    request = json!({"action": "status", "job_id": report["job_id"]});
                }
                Some("done") => return Ok(report["report"].clone()),
                _ => {
                    return Err(report["message"]
                        .as_str()
                        .unwrap_or("The installer stopped")
                        .to_owned());
                }
            },
            Ok(ClientResponse::Error { message, .. }) | Err(message) => return Err(message),
            _ => return Err("Unexpected installer response".into()),
        }
    }
}

/// The step `sbm-live` reported for the job that started at `since`.
fn progress_step(since: SystemTime) -> Option<String> {
    let modified = fs::metadata(PROGRESS).ok()?.modified().ok()?;
    if modified < since {
        return None;
    }
    let step = fs::read_to_string(PROGRESS).ok()?;
    let step = step.trim();
    (!step.is_empty() && step.len() <= 160).then(|| step.to_owned())
}

fn clock(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

impl Installer {
    fn empty() -> Self {
        Self {
            stage: Stage::Loading,
            disks: Vec::new(),
            disk: 0,
            settings: None,
            allow_dev_components: false,
            carry_dev_components: false,
            task: Task::Install,
            shrink_partition: 0,
            shrink_mib: 1024,
            plan: Plan::Empty,
            generation: 0,
            shown: 0,
            running: None,
            queued: None,
            page: 0,
            applied: (Task::Install, true),
        }
    }

    /// Open the installer and start inspecting the drives.
    pub fn open(tx: &Sender<BgResult>) -> Self {
        let mut installer = Self::empty();
        installer.start(Job::Inspect, json!({"action": "inspect"}), tx);
        installer
    }

    /// Whether a job runs, so the screen should keep animating.
    pub fn busy(&self) -> bool {
        self.running.is_some()
    }

    /// Whether leaving the screen would hide a change in progress.
    pub fn applying(&self) -> bool {
        matches!(self.stage, Stage::Applying)
    }

    fn start(&mut self, job: Job, request: Value, tx: &Sender<BgResult>) {
        self.running = Some(Running {
            job,
            started: Instant::now(),
            since: SystemTime::now(),
        });
        let tx = tx.clone();
        thread::spawn(move || {
            let result = run(request);
            let _ = tx.send(BgResult::Installer(job, result));
        });
    }

    fn current_disk(&self) -> Option<&Value> {
        self.disks.get(self.disk)
    }

    /// The preview request for the current choices, if they need one.
    fn request(&self) -> Option<Value> {
        let disk = self.current_disk()?;
        if disk["blocked"].is_string() {
            return None;
        }
        match self.task {
            Task::Install => {
                let mut request = self.settings.as_ref()?.request();
                if self.carry_dev_components {
                    request["carry_dev_components"] = Value::Bool(true);
                }
                Some(request)
            }
            // Checking a filesystem can take minutes; it runs on request only.
            Task::MakeRoom => None,
            task => Some(json!({
                "action": "prepare_maintenance",
                "disk_id": disk["disk"]["identity"]["stable_id"],
                "operation": task.operation()?,
            })),
        }
    }

    fn submit(&mut self, request: Option<Value>, tx: &Sender<BgResult>) {
        self.generation += 1;
        self.page = 0;
        match request {
            None => {
                self.plan = Plan::Empty;
                self.shown = self.generation;
                self.queued = None;
            }
            Some(request) if self.running.is_some() => self.queued = Some(request),
            Some(request) => self.start(Job::Preview(self.generation), request, tx),
        }
    }

    fn refresh(&mut self, tx: &Sender<BgResult>) {
        let request = self.request();
        self.submit(request, tx);
    }

    fn select_disk(&mut self, index: usize, tx: &Sender<BgResult>) {
        self.disk = index;
        self.settings = self.current_disk().cloned().map(Settings::new);
        self.carry_dev_components = false;
        self.task = self.current_disk().map_or(Task::Install, default_task);
        self.shrink_partition = 0;
        self.refresh(tx);
    }

    /// The plan can be applied: it belongs to the current choices and no
    /// newer preview is on its way.
    fn current(&self) -> bool {
        self.running.is_none()
            && self.queued.is_none()
            && self.shown == self.generation
            && matches!(self.plan, Plan::Ready(_))
    }

    fn updating(&self) -> bool {
        self.queued.is_some()
            || self
                .running
                .as_ref()
                .is_some_and(|running| matches!(running.job, Job::Preview(_)))
    }

    pub fn update(&mut self, msg: Msg, tx: &Sender<BgResult>) {
        if !matches!(self.stage, Stage::Editing) && !matches!(msg, Msg::Reinspect) {
            return;
        }
        match msg {
            Msg::Disk(index) if index < self.disks.len() && index != self.disk => {
                self.select_disk(index, tx);
            }
            Msg::Task(task) if task != self.task => {
                self.task = task;
                self.refresh(tx);
            }
            Msg::Full(full) => self.change(tx, |s| s.full = full),
            Msg::CarryDevComponents => {
                if self.allow_dev_components {
                    self.carry_dev_components = !self.carry_dev_components;
                    self.refresh(tx);
                }
            }
            Msg::Esp(esp) => self.change(tx, |s| s.esp = esp),
            Msg::Region(region) => self.change(tx, |s| {
                s.region = region;
                s.at_end = false;
            }),
            Msg::AtEnd(at_end) => self.change(tx, |s| s.at_end = at_end),
            Msg::ShrinkPartition(index) => {
                self.shrink_partition = index;
                self.submit(None, tx);
            }
            Msg::ShrinkSize(mib) => {
                self.shrink_mib = mib;
                self.submit(None, tx);
            }
            Msg::CheckShrink => {
                let Some(disk) = self.current_disk() else {
                    return;
                };
                let Some((partuuid, _)) = shrinkable(disk).into_iter().nth(self.shrink_partition)
                else {
                    return;
                };
                let request = json!({
                    "action": "prepare_resize",
                    "disk_id": disk["disk"]["identity"]["stable_id"],
                    "partuuid": partuuid,
                    "mib": self.shrink_mib,
                    "download": true,
                });
                self.submit(Some(request), tx);
            }
            Msg::Apply(request) => {
                let Plan::Ready(plan) = &self.plan else {
                    return;
                };
                if !self.current() || plan["storage"]["plan_id"] != request["plan_id"] {
                    return;
                }
                let full = plan["profile"] != "uefi_only";
                self.applied = (self.task, full);
                self.stage = Stage::Applying;
                self.start(Job::Apply, request, tx);
            }
            Msg::Page(page) => self.page = page,
            Msg::Reinspect => {
                if self.running.is_none() {
                    self.stage = Stage::Loading;
                    self.start(Job::Inspect, json!({"action": "inspect"}), tx);
                }
            }
            Msg::Disk(_) | Msg::Task(_) | Msg::Review => {}
        }
    }

    fn change(&mut self, tx: &Sender<BgResult>, edit: impl FnOnce(&mut Settings)) {
        if self.task != Task::Install {
            return;
        }
        if let Some(settings) = self.settings.as_mut() {
            edit(settings);
            self.refresh(tx);
        }
    }

    pub fn finished(&mut self, job: Job, result: Result<Value, String>, tx: &Sender<BgResult>) {
        self.running = None;
        match job {
            Job::Inspect => match result {
                Ok(report) => {
                    self.allow_dev_components = report["allow_dev_components"] == true;
                    let previous = self
                        .current_disk()
                        .map(|disk| disk["disk"]["identity"]["stable_id"].clone());
                    self.disks = report["disks"].as_array().cloned().unwrap_or_default();
                    let index = self
                        .disks
                        .iter()
                        .position(|disk| {
                            Some(&disk["disk"]["identity"]["stable_id"]) == previous.as_ref()
                        })
                        .or_else(|| self.disks.iter().position(|d| !d["blocked"].is_string()))
                        .unwrap_or(0);
                    self.stage = Stage::Editing;
                    self.queued = None;
                    self.select_disk(index, tx);
                }
                Err(message) => self.stage = Stage::Unavailable(message),
            },
            Job::Preview(generation) => {
                if generation == self.generation {
                    self.plan = match result {
                        Ok(report) => Plan::Ready(report),
                        Err(message) => Plan::Failed(message),
                    };
                    self.shown = generation;
                    self.page = 0;
                }
            }
            Job::Apply => {
                self.stage = match result {
                    Ok(report) => {
                        Stage::Done(report["message"].as_str().unwrap_or_default().to_owned())
                    }
                    Err(message) => Stage::Failed(message),
                };
            }
        }
        if let Some(request) = self.queued.take() {
            self.start(Job::Preview(self.generation), request, tx);
        }
    }

    /// The confirmation dialog for the current plan.
    pub fn confirmation(&self) -> Option<Modal> {
        let Plan::Ready(report) = &self.plan else {
            return None;
        };
        if !self.current() {
            return None;
        }
        let id = report["storage"]["plan_id"].as_str()?;
        let bitlocker = report["bitlocker"] == true;
        let backup = report["storage"]["destructive"] == true;
        let disk = self.current_disk()?;
        let name = format!("{} ({})", disk_title(disk), disk_path(disk));
        let technical: Vec<String> = report["storage"]["dry_run_summary"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let (title, mut lines, details) = match self.task {
            Task::Install => (
                format!("Install Smart Boot Menu on {name}?"),
                InstallLayout::from_report(report).map(|layout| layout.summary)?,
                technical,
            ),
            task => {
                let title = match task {
                    Task::Repair => format!("Repair the SBM boot entry on {name}?"),
                    Task::Uninstall | Task::RemovePartitions => {
                        format!("Uninstall Smart Boot Menu from {name}?")
                    }
                    Task::Rollback => format!("Roll back the failed install on {name}?"),
                    _ => format!("Shrink a partition on {name}?"),
                };
                (title, technical.into_iter().skip(1).collect(), Vec::new())
            }
        };
        let warning = match (bitlocker, backup) {
            (true, true) => Some(
                "BitLocker is on and this changes existing data. Have the BitLocker recovery key and a current backup.",
            ),
            (true, false) => Some(
                "BitLocker is on. Windows may ask for its recovery key after the boot order changes. Have it ready.",
            ),
            (false, true) => Some("This changes an existing partition. Have a current backup."),
            (false, false) => None,
        };
        let verb = match self.task {
            Task::Install => "Install",
            task => task.verb(),
        };
        let mut confirm = match (bitlocker, backup) {
            (true, true) => format!("I have the key and a backup · {verb}"),
            (true, false) => format!("I have the recovery key · {verb}"),
            (false, true) => format!("I have a backup · {verb}"),
            (false, false) => verb.to_owned(),
        };
        let dev_components: Vec<_> = report["dev_components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut request = json!({
            "action": "apply",
            "plan_id": id,
            "bitlocker_ack": bitlocker,
            "backup_ack": backup,
        });
        if !dev_components.is_empty() {
            lines.push(format!(
                "Carry development-signed overrides: {}",
                dev_components.join(", ")
            ));
            confirm.push_str(" with dev overrides");
            request["dev_components_ack"] = Value::Bool(true);
        }
        Some(Modal {
            title,
            lines,
            warning: warning.map(str::to_owned),
            details,
            confirm,
            style: if backup {
                Style::Danger
            } else {
                Style::Primary
            },
            action: Action::Installer(Msg::Apply(request)),
            local_only: true,
            remote_blocked: false,
        })
    }

    pub fn render(&self, ui: &mut Ui, (x, y, w, h): Rect) {
        ui.fb.fill_rounded_rect(x, y, w, h, 12, crate::bg_panel());
        ui.fb.stroke_rounded_rect(x, y, w, h, 12, border());
        ui.text(
            FontFace::SemiBold,
            19,
            x + 20,
            y + 16,
            w - 40,
            "Install Smart Boot Menu on an internal drive",
            text_main(),
        );
        let body = (x + 20, y + 50, w - 40, h - 50 - 68);
        match &self.stage {
            Stage::Loading => {
                let step = self
                    .step()
                    .unwrap_or_else(|| "Checking the internal drives".into());
                self.waiting(ui, body, &step, None);
            }
            Stage::Unavailable(message) => outcome(
                ui,
                body,
                red(),
                "Can't check the internal drives",
                &[message.as_str()],
            ),
            Stage::Editing => {
                let left_w = (body.2 * 2 / 5).clamp(360, 560);
                self.choices(ui, (body.0, body.1, left_w, body.3));
                self.plan_panel(
                    ui,
                    (body.0 + left_w + 24, body.1, body.2 - left_w - 24, body.3),
                );
            }
            Stage::Applying => {
                let step = self.step().unwrap_or_else(|| "Starting".into());
                let note = match self.applied.0 {
                    Task::MakeRoom => {
                        "Keep the computer on. Resizing can take a long time and must not be interrupted."
                    }
                    _ => "Keep the computer on and the USB drive connected.",
                };
                self.waiting(ui, body, &step, Some(note));
            }
            Stage::Done(message) => {
                let (title, body_text) = self.done_text(message);
                outcome(ui, body, green(), &title, &[body_text.as_str()]);
            }
            Stage::Failed(message) => outcome(
                ui,
                body,
                red(),
                "The change stopped before it finished",
                &[
                    message.as_str(),
                    "Review the drive again: it offers a rollback when the journal allows one.",
                ],
            ),
        }
        self.footer(ui, (x + 20, y + h - 58, w - 40, 42));
    }

    fn step(&self) -> Option<String> {
        self.running
            .as_ref()
            .and_then(|running| progress_step(running.since))
    }

    fn done_text(&self, message: &str) -> (String, String) {
        let disk = self
            .current_disk()
            .map(|disk| format!("{} ({})", disk_title(disk), disk_path(disk)))
            .unwrap_or_default();
        match self.applied {
            (Task::Install, true) => (
                format!("Smart Boot Menu is installed on {disk}"),
                "Restart to use it. The computer now starts Smart Boot Menu and Recovery Linux from the internal drive, so you can remove the USB drive.".into(),
            ),
            (Task::Install, false) => (
                format!("Smart Boot Menu is installed on {disk}"),
                "Restart to use it. Keep the USB drive: Recovery Linux still starts from it.".into(),
            ),
            (Task::Repair, _) => (
                "The boot entry is repaired".into(),
                "Smart Boot Menu is first in the UEFI boot order again.".into(),
            ),
            (Task::Uninstall | Task::RemovePartitions, _) => (
                format!("Smart Boot Menu was removed from {disk}"),
                "The previous UEFI boot order is restored.".into(),
            ),
            (Task::Rollback, _) => (
                "The failed install was rolled back".into(),
                "The drive is back to its layout before the install.".into(),
            ),
            (Task::MakeRoom, _) => (
                "Space is ready".into(),
                if message.contains("chkdsk") {
                    "Windows will check the disk the next time it starts. Continue to plan the install in the new free space.".into()
                } else {
                    "Continue to plan the install in the new free space.".into()
                },
            ),
        }
    }

    fn waiting(&self, ui: &mut Ui, (x, y, w, _): Rect, step: &str, note: Option<&str>) {
        let elapsed = self
            .running
            .as_ref()
            .map_or(Duration::ZERO, |running| running.started.elapsed());
        let title = match (&self.stage, self.applied.0) {
            (Stage::Applying, Task::Install) => "Installing Smart Boot Menu",
            (Stage::Applying, Task::MakeRoom) => "Shrinking the partition",
            (Stage::Applying, _) => "Applying the change",
            _ => "Checking the internal drives",
        };
        let cy = y + 70;
        ui.spinner(x + 34, cy, 16, (elapsed.as_millis() / 110) as usize);
        ui.text(
            FontFace::SemiBold,
            22,
            x + 72,
            cy - 30,
            w - 92,
            title,
            text_main(),
        );
        ui.text(
            FontFace::Regular,
            17,
            x + 72,
            cy + 2,
            w - 92,
            &format!("{step}…"),
            text_muted(),
        );
        ui.text(
            FontFace::Mono,
            14,
            x + 72,
            cy + 30,
            200,
            &format!("{} elapsed", clock(elapsed)),
            text_dim(),
        );
        if let Some(note) = note {
            ui.paragraph(
                FontFace::Regular,
                16,
                (x + 72, cy + 66, w - 92),
                22,
                3,
                note,
                amber(),
            );
        }
    }

    fn choices(&self, ui: &mut Ui, (x, y, w, h): Rect) {
        let Some(disk) = self.current_disk() else {
            ui.text(
                FontFace::Regular,
                16,
                x,
                y,
                w,
                "No internal NVMe or SATA drive was found.",
                text_muted(),
            );
            return;
        };
        let mut tasks = tasks(disk);
        if self.task == Task::MakeRoom && !tasks.contains(&Task::MakeRoom) {
            tasks.push(Task::MakeRoom);
        }
        let settings = self.settings.as_ref();
        let esps = settings.map(Settings::esp_choices).unwrap_or_default();
        let regions = settings.map(Settings::region_choices).unwrap_or_default();
        let region_selected = settings.is_some_and(|s| s.region.is_some());
        let room = shrinkable(disk);

        // Size rows and vertical spacing so every choice fits inside `h`.
        let show_tasks = tasks.len() > 1;
        let mut rows = self.disks.len();
        let mut sections = 1_i32;
        let mut gaps = 1_i32;
        let mut extra = 0_i32;
        if show_tasks {
            rows += tasks.len();
            sections += 1;
            gaps += 1;
        }
        match self.task {
            Task::Install => {
                rows += esps.len() + regions.len();
                rows += usize::from(self.allow_dev_components);
                sections += 3;
                gaps += 2;
                extra += 40 + 22;
                if region_selected {
                    extra += 38;
                }
                if !room.is_empty() {
                    extra += 26;
                }
            }
            Task::MakeRoom => {
                rows += room.len();
                sections += 2;
                gaps += 1;
                extra += 46 + 48 + 56;
            }
            _ => {}
        }
        let roomy_fixed = sections * 22 + gaps * 12 + extra;
        let roomy_row = (h - roomy_fixed) / rows.max(1) as i32 - 6;
        let (row, row_gap, section_h, section_gap, seg_h, desc_h) = if roomy_row >= 32 {
            (roomy_row.clamp(32, 46), 6, 22, 12, 34, 22)
        } else {
            let compact_fixed = sections * 19 + gaps * 7 + (extra - 6).max(0);
            let compact_row = ((h - compact_fixed) / rows.max(1) as i32 - 4).clamp(26, 34);
            (compact_row, 4, 19, 7, 30, 18)
        };
        let mut col = Column {
            x,
            y,
            w,
            row,
            row_gap,
            section_h,
            section_gap,
        };

        col.section(ui, "DRIVE");
        for (index, item) in self.disks.iter().enumerate() {
            let blocked = item["blocked"].as_str();
            let mut detail = disk_detail(item);
            if let Some(reason) = blocked {
                detail = reason.to_owned();
            } else if installed(item) {
                detail = format!("SBM installed · {detail}");
            }
            let action = (blocked.is_none() && index != self.disk)
                .then_some(Action::Installer(Msg::Disk(index)));
            col.option(ui, index == self.disk, &disk_title(item), &detail, action);
        }
        col.gap();
        if let Some(reason) = disk["blocked"].as_str() {
            ui.paragraph(FontFace::Regular, 15, (x, col.y, w), 20, 4, reason, amber());
            return;
        }

        if show_tasks {
            col.section(
                ui,
                if installed(disk) {
                    "SMART BOOT MENU IS INSTALLED HERE"
                } else {
                    "WHAT TO DO"
                },
            );
            for task in &tasks {
                let (title, detail) = task.choice();
                col.option(
                    ui,
                    *task == self.task,
                    title,
                    detail,
                    Some(Action::Installer(Msg::Task(*task))),
                );
            }
            col.gap();
        }

        match self.task {
            Task::Install => {
                let Some(settings) = settings else { return };
                col.section(ui, "WHAT TO INSTALL");
                ui.segmented(
                    (x, col.y, w, seg_h),
                    &[
                        (
                            "Full",
                            settings.full,
                            Some(Action::Installer(Msg::Full(true))),
                        ),
                        (
                            "UEFI only",
                            !settings.full,
                            Some(Action::Installer(Msg::Full(false))),
                        ),
                    ],
                );
                col.y += seg_h + 5;
                let description = if settings.full {
                    "Boot menu and Recovery Linux. Works without the USB drive."
                } else {
                    "Boot menu only. Recovery Linux keeps starting from the USB drive."
                };
                ui.text(
                    FontFace::Regular,
                    14,
                    x + 2,
                    col.y,
                    w,
                    description,
                    text_muted(),
                );
                col.y += desc_h;
                if self.allow_dev_components {
                    col.option(
                        ui,
                        self.carry_dev_components,
                        "Carry dev-signed overrides",
                        if self.carry_dev_components {
                            "On · review before installing"
                        } else {
                            "Off · release signatures only"
                        },
                        Some(Action::Installer(Msg::CarryDevComponents)),
                    );
                }
                col.gap();

                col.section(ui, "EFI SYSTEM PARTITION FOR THE BOOT MENU");
                for (esp, choice) in &esps {
                    col.option(
                        ui,
                        settings.esp == *esp,
                        &choice.title,
                        &choice.detail,
                        Some(Action::Installer(Msg::Esp(*esp))),
                    );
                }
                col.gap();

                col.section(ui, "WHERE NEW PARTITIONS GO");
                for (region, choice) in &regions {
                    col.option(
                        ui,
                        settings.region == *region,
                        &choice.title,
                        &choice.detail,
                        Some(Action::Installer(Msg::Region(*region))),
                    );
                }
                if region_selected {
                    ui.segmented(
                        (x + 42, col.y, w - 42, seg_h),
                        &[
                            (
                                "Start of free space",
                                !settings.at_end,
                                Some(Action::Installer(Msg::AtEnd(false))),
                            ),
                            (
                                "End of free space",
                                settings.at_end,
                                Some(Action::Installer(Msg::AtEnd(true))),
                            ),
                        ],
                    );
                    col.y += seg_h + 4;
                }
                if !room.is_empty() && col.y + 22 <= y + h {
                    let label = "Not enough free space? Shrink a partition…";
                    let rect = (
                        x,
                        col.y + 2,
                        ui.width(FontFace::SemiBold, 14, label) + 8,
                        22,
                    );
                    let color = if ui.hovered(rect) {
                        text_main()
                    } else {
                        accent()
                    };
                    ui.text(FontFace::SemiBold, 14, x + 2, col.y + 3, w, label, color);
                    ui.hits.push(crate::HitRect {
                        x: rect.0,
                        y: rect.1,
                        w: rect.2,
                        h: rect.3,
                        action: Action::Installer(Msg::Task(Task::MakeRoom)),
                    });
                }
            }
            Task::MakeRoom => {
                col.section(ui, "PARTITION TO SHRINK");
                for (index, (_, label)) in room.iter().enumerate() {
                    let (title, detail) = label.split_once('|').unwrap_or((label, ""));
                    col.option(
                        ui,
                        index == self.shrink_partition,
                        title,
                        detail,
                        Some(Action::Installer(Msg::ShrinkPartition(index))),
                    );
                }
                col.gap();
                col.section(ui, "SPACE TO FREE AT ITS END");
                let labels = SHRINK_SIZES.map(|mib| {
                    if mib >= 1024 {
                        format!("{} GiB", mib / 1024)
                    } else {
                        format!("{mib} MiB")
                    }
                });
                let items: Vec<_> = SHRINK_SIZES
                    .iter()
                    .zip(&labels)
                    .map(|(mib, label)| {
                        (
                            label.as_str(),
                            *mib == self.shrink_mib,
                            Some(Action::Installer(Msg::ShrinkSize(*mib))),
                        )
                    })
                    .collect();
                ui.segmented((x, col.y, w, seg_h), &items);
                col.y += seg_h + 10;
                let checking = self.updating();
                ui.button(
                    (x, col.y, w, 38),
                    if checking {
                        "Checking…"
                    } else {
                        "Check the partition"
                    },
                    Style::Normal,
                    (!checking && !room.is_empty()).then_some(Action::Installer(Msg::CheckShrink)),
                );
                col.y += 44;
                if col.y + 20 <= y + h {
                    ui.paragraph(
                        FontFace::Regular,
                        14,
                        (x, col.y, w),
                        18,
                        3,
                        "The check reads the whole filesystem and may download its tools, so it can take minutes. Nothing changes until you confirm.",
                        text_muted(),
                    );
                }
            }
            _ => {}
        }
    }

    fn plan_panel(&self, ui: &mut Ui, (x, y, w, h): Rect) {
        ui.fb.fill_rounded_rect(x, y, w, h, 10, bg_canvas());
        ui.fb.stroke_rounded_rect(x, y, w, h, 10, border());
        let (x, y, w, h) = (x + 18, y + 16, w - 36, h - 30);
        ui.text(FontFace::SemiBold, 17, x, y, w - 220, "Plan", text_main());
        let updating = self.updating();
        let (badge, color) = match &self.plan {
            _ if updating => ("Updating…", accent()),
            Plan::Ready(_) => ("Up to date", green()),
            Plan::Failed(_) => ("Needs other choices", amber()),
            Plan::Empty => ("No plan yet", text_dim()),
        };
        ui.badge(x + w, y - 3, badge, color);
        let top = y + 34;
        let body = (x, top, w, h - 34);

        match &self.plan {
            Plan::Empty if updating => {
                let step = self
                    .step()
                    .unwrap_or_else(|| "Preparing the preview".into());
                let elapsed = self
                    .running
                    .as_ref()
                    .map_or(Duration::ZERO, |r| r.started.elapsed());
                ui.spinner(x + 22, top + 40, 14, (elapsed.as_millis() / 110) as usize);
                ui.text(
                    FontFace::SemiBold,
                    17,
                    x + 52,
                    top + 29,
                    w - 60,
                    &format!("{step}…"),
                    text_main(),
                );
                ui.paragraph(
                    FontFace::Regular,
                    15,
                    (x + 52, top + 56, w - 60),
                    20,
                    3,
                    "The first preview checks the Recovery Linux files and takes a few seconds. Later changes update the plan right away.",
                    text_muted(),
                );
            }
            Plan::Empty => {
                let hint = match self.task {
                    Task::MakeRoom => {
                        "Choose a partition and how much space to free, then check it. The plan shows the result before anything changes."
                    }
                    _ => "Choose what to do with this drive.",
                };
                ui.paragraph(
                    FontFace::Regular,
                    15,
                    (x, top + 6, w),
                    21,
                    4,
                    hint,
                    text_muted(),
                );
            }
            Plan::Failed(message) => {
                let lines = wrap(ui.te, FontFace::Regular, 15, message, w - 32, 6);
                let card_h = 48 + lines.len() as i32 * 21;
                ui.fb.fill_rounded_rect(x, top, w, card_h, 8, amber_bg());
                ui.fb.stroke_rounded_rect(x, top, w, card_h, 8, amber());
                ui.text(
                    FontFace::SemiBold,
                    16,
                    x + 16,
                    top + 12,
                    w - 32,
                    "These choices don't work on this drive",
                    amber(),
                );
                for (index, line) in lines.iter().enumerate() {
                    ui.text(
                        FontFace::Regular,
                        15,
                        x + 16,
                        top + 38 + index as i32 * 21,
                        w - 32,
                        line,
                        text_main(),
                    );
                }
                ui.paragraph(
                    FontFace::Regular,
                    15,
                    (x, top + card_h + 14, w),
                    21,
                    3,
                    "Change a choice on the left and the plan updates.",
                    text_muted(),
                );
            }
            Plan::Ready(report) => self.plan_details(ui, report, body),
        }
        if updating && !matches!(self.plan, Plan::Empty) {
            // Keep the old plan in view, visibly out of date.
            ui.fb.fill_rect(
                body.0 - 8,
                body.1 - 4,
                body.2 + 16,
                body.3 + 8,
                Color::rgba(bg_canvas().r, bg_canvas().g, bg_canvas().b, 150),
            );
        }
    }

    fn plan_details(&self, ui: &mut Ui, report: &Value, (x, y, w, h): Rect) {
        let mut cy = y;
        if report["bitlocker"] == true {
            cy += ui.paragraph(
                FontFace::Regular,
                15,
                (x, cy, w),
                20,
                2,
                "BitLocker is on: Windows may ask for its recovery key after the boot order changes.",
                amber(),
            ) + 8;
        }
        let layout = InstallLayout::from_report(report);
        let lines: Vec<String> = match &layout {
            Some(layout) => layout.summary.clone(),
            None => report["storage"]["dry_run_summary"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .skip(1)
                .map(str::to_owned)
                .collect(),
        };
        for line in &lines {
            if cy + 22 > y + h {
                break;
            }
            ui.fb.fill_rounded_rect(x + 2, cy + 7, 6, 6, 3, accent());
            cy += ui.paragraph(
                FontFace::Regular,
                15,
                (x + 18, cy, w - 18),
                20,
                2,
                line,
                text_main(),
            ) + 3;
        }
        let Some(layout) = layout else {
            return;
        };
        cy += 14;
        let list = (x, cy, w, (y + h - cy).max(InstallLayout::MAP_H + 32));
        let (page, pages) = layout.render(ui, list, self.page);
        if pages > 1 {
            let label = format!("{} of {pages}", page + 1);
            let right = x + w;
            let py = cy + 52;
            for (text, next, bx) in [
                ("›", (page + 1 < pages).then_some(page + 1), right - 36),
                ("‹", page.checked_sub(1), right - 76),
            ] {
                ui.button(
                    (bx, py, 36, 26),
                    text,
                    Style::Normal,
                    next.map(|p| Action::Installer(Msg::Page(p))),
                );
            }
            ui.text_right(
                FontFace::Regular,
                13,
                right - 84,
                py + 5,
                &label,
                text_muted(),
            );
        }
    }

    fn footer(&self, ui: &mut Ui, (x, y, w, h): Rect) {
        ui.fb.fill_rect(x - 20, y - 10, w + 40, 1, border());
        let back = |label| (label, Style::Normal, Some(Action::CloseInstaller));
        let (left, right): (Option<FooterLeft>, Option<FooterRight>) = match &self.stage {
            Stage::Loading => (Some(back("Back")), None),
            Stage::Unavailable(_) => (
                Some(back("Back")),
                Some((
                    "Try again".into(),
                    Style::Normal,
                    Some(Action::Installer(Msg::Reinspect)),
                )),
            ),
            Stage::Editing => {
                let ready = self.current();
                (
                    Some(back("Back")),
                    Some((
                        self.task.verb().into(),
                        if self.task == Task::RemovePartitions || self.task == Task::MakeRoom {
                            Style::Danger
                        } else {
                            Style::Primary
                        },
                        ready.then_some(Action::Installer(Msg::Review)),
                    )),
                )
            }
            Stage::Applying => (None, None),
            Stage::Done(_) if self.applied.0 == Task::MakeRoom => (
                Some(back("Close")),
                Some((
                    "Continue".into(),
                    Style::Primary,
                    Some(Action::Installer(Msg::Reinspect)),
                )),
            ),
            Stage::Done(_) => (
                Some(back("Close")),
                Some((
                    "Restart now".into(),
                    Style::Primary,
                    Some(Action::Power(PowerAction::Reboot)),
                )),
            ),
            Stage::Failed(_) => (
                Some(back("Close")),
                Some((
                    "Review the drive again".into(),
                    Style::Primary,
                    Some(Action::Installer(Msg::Reinspect)),
                )),
            ),
        };
        if let Some((label, style, action)) = left {
            ui.button((x, y, 160, h), label, style, action);
        }
        let mut status_right = x + w;
        if let Some((label, style, action)) = right {
            let bw = (ui.width(FontFace::SemiBold, 17, &label) + 64).max(240);
            ui.button((x + w - bw, y, bw, h), &label, style, action);
            status_right = x + w - bw - 20;
        }
        let status = match &self.stage {
            Stage::Editing if self.updating() => "Updating the plan…",
            Stage::Editing if self.current() => "Nothing changes until you confirm.",
            Stage::Editing if matches!(self.plan, Plan::Failed(_)) => {
                "Change a choice to get a plan that works."
            }
            Stage::Applying => "Don't turn off the computer or remove the USB drive.",
            _ => "",
        };
        let sw = ui.width(FontFace::Regular, 15, status);
        ui.text(
            FontFace::Regular,
            15,
            (status_right - sw).max(x + 180),
            y + h / 2 - 10,
            status_right - x - 180,
            status,
            text_muted(),
        );
    }
}

/// Successive controls in one column.
struct Column {
    x: i32,
    y: i32,
    w: i32,
    row: i32,
    row_gap: i32,
    section_h: i32,
    section_gap: i32,
}

impl Column {
    fn section(&mut self, ui: &mut Ui, label: &str) {
        ui.section(self.x, self.y, self.w, label);
        self.y += self.section_h;
    }

    fn option(
        &mut self,
        ui: &mut Ui,
        selected: bool,
        title: &str,
        detail: &str,
        action: Option<Action>,
    ) {
        ui.option(
            (self.x, self.y, self.w, self.row),
            selected,
            title,
            detail,
            action,
        );
        self.y += self.row + self.row_gap;
    }

    fn gap(&mut self) {
        self.y += self.section_gap;
    }
}

/// A result screen: a coloured mark, a heading and wrapped paragraphs.
fn outcome(ui: &mut Ui, (x, y, w, _): Rect, color: Color, title: &str, paragraphs: &[&str]) {
    ui.fb.fill_rounded_rect(x + 14, y + 40, 40, 40, 20, color);
    let mark = if color == green() { "✓" } else { "!" };
    let mw = ui.width(FontFace::SemiBold, 24, mark);
    ui.text(
        FontFace::SemiBold,
        24,
        x + 34 - mw / 2,
        y + 45,
        40,
        mark,
        bg_canvas(),
    );
    let mut cy = y + 38;
    cy += ui.paragraph(
        FontFace::SemiBold,
        22,
        (x + 72, cy, w - 92),
        30,
        2,
        title,
        text_main(),
    ) + 10;
    for paragraph in paragraphs {
        cy += ui.paragraph(
            FontFace::Regular,
            17,
            (x + 72, cy, w - 92),
            24,
            8,
            paragraph,
            text_muted(),
        ) + 12;
    }
}

#[cfg(test)]
impl Installer {
    /// An installer showing `report` from `inspect`, without background jobs.
    pub(crate) fn inspected(report: &Value) -> Self {
        let mut installer = Self::empty();
        installer.disks = report["disks"].as_array().cloned().unwrap_or_default();
        installer.stage = Stage::Editing;
        installer.settings = installer.current_disk().cloned().map(Settings::new);
        installer.task = installer.current_disk().map_or(Task::Install, default_task);
        installer
    }

    pub(crate) fn settings_mut(&mut self) -> &mut Settings {
        self.settings.as_mut().expect("drive settings")
    }

    /// Record a choice change that is waiting for its preview.
    pub(crate) fn pending(&mut self) {
        self.generation += 1;
        self.running = Some(Running {
            job: Job::Preview(self.generation),
            started: Instant::now(),
            since: SystemTime::now(),
        });
    }

    pub(crate) fn show(&mut self, result: Result<Value, String>) {
        let (tx, _rx) = std::sync::mpsc::channel();
        if self.running.is_none() {
            self.generation += 1;
            self.running = Some(Running {
                job: Job::Preview(self.generation),
                started: Instant::now(),
                since: SystemTime::now(),
            });
        }
        self.finished(Job::Preview(self.generation), result, &tx);
    }

    pub(crate) fn set_applying(&mut self) {
        self.applied = (Task::Install, true);
        self.stage = Stage::Applying;
        self.running = Some(Running {
            job: Job::Apply,
            started: Instant::now() - Duration::from_secs(14),
            since: SystemTime::now(),
        });
    }

    pub(crate) fn set_done(&mut self) {
        self.applied = (Task::Install, true);
        self.running = None;
        self.stage = Stage::Done("Smart Boot Menu installed".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::tests::hp_disk;

    fn installer() -> Installer {
        Installer::inspected(&json!({"disks": [hp_disk()], "bitlocker": false}))
    }

    #[test]
    fn only_the_newest_preview_is_shown_and_installable() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut installer = installer();
        // A preview is running when the user changes two choices.
        installer.pending();
        let first = installer.generation;
        installer.queued = Some(json!({"action": "prepare"}));
        installer.generation += 2;
        // The stale preview arrives: it is dropped and the queued one starts.
        installer.finished(
            Job::Preview(first),
            Ok(json!({"storage": {"plan_id": "old"}})),
            &tx,
        );
        assert!(matches!(installer.plan, Plan::Empty));
        assert!(installer.queued.is_none());
        assert!(matches!(
            installer.running.as_ref().map(|r| r.job),
            Some(Job::Preview(g)) if g == installer.generation
        ));
        assert!(!installer.current());
        // The current one arrives and becomes installable.
        installer.finished(
            Job::Preview(installer.generation),
            Ok(json!({"storage": {"plan_id": "new"}})),
            &tx,
        );
        assert!(installer.current());
        // Applying a plan the user did not see is refused.
        installer.update(Msg::Apply(json!({"plan_id": "old"})), &tx);
        assert!(matches!(installer.stage, Stage::Editing));
    }
}
