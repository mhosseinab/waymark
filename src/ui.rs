use crate::*;
use std::{io::Write, path::PathBuf, sync::atomic::Ordering::Relaxed};
mod events;
mod ownership;

const BG: Color32 = Color32::from_rgb(16, 24, 32);
const SIDEBAR: Color32 = Color32::from_rgb(19, 30, 39);
const PANEL: Color32 = Color32::from_rgb(24, 38, 49);
const SURFACE: Color32 = Color32::from_rgb(28, 43, 54);
const RAISED: Color32 = Color32::from_rgb(33, 50, 63);
const BORDER: Color32 = Color32::from_rgb(48, 67, 79);
const DIM: Color32 = Color32::from_rgb(145, 171, 182);
const SUB: Color32 = Color32::from_rgb(185, 204, 211);
const WHITE: Color32 = Color32::from_rgb(242, 249, 249);
const MINT: Color32 = Color32::from_rgb(114, 243, 210);
const INK: Color32 = Color32::from_rgb(16, 37, 31);
const TINT: Color32 = Color32::from_rgb(35, 63, 61);
const SELECTED: Color32 = Color32::from_rgb(32, 57, 55);
const WARN: Color32 = Color32::from_rgb(246, 194, 118);
const RED: Color32 = Color32::from_rgb(255, 154, 139);
const TYPES: [&str; 7] = [
    "All", "Firewall", "Network", "DNS", "Files", "Registry", "Process",
];
const LOGO: &[u8] = include_bytes!("../assets/waymark.png");

pub(crate) fn app_icon() -> Option<IconData> {
    eframe::icon_data::from_png_bytes(LOGO).ok()
}

fn color(kind: &str) -> Color32 {
    match kind {
        "Firewall" => WARN,
        "Network" => Color32::from_rgb(125, 229, 205),
        "DNS" => Color32::from_rgb(182, 175, 250),
        "Files" => Color32::from_rgb(242, 203, 143),
        "Registry" => Color32::from_rgb(228, 175, 226),
        "Process" => Color32::from_rgb(165, 210, 251),
        _ => SUB,
    }
}

fn primary(label: &str) -> Button<'_> {
    Button::new(RichText::new(label).color(INK).strong())
        .fill(MINT)
        .stroke(Stroke::NONE)
        .min_size(vec2(0., 34.))
}

fn dot(ui: &mut Ui, tone: Color32) {
    let (slot, _) = ui.allocate_exact_size(Vec2::splat(7.), Sense::hover());
    ui.painter().circle_filled(slot.center(), 3., tone);
}

fn badge(ui: &mut Ui, label: &str, fill: Color32, text: Color32) {
    Frame::new()
        .fill(fill)
        .corner_radius(5)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(11.).strong().color(text));
        });
}

fn panel(fill: Color32, horizontal: i8, vertical: i8) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(horizontal, vertical))
}

fn texture(ctx: &Context, bytes: &[u8], name: &str) -> Option<TextureHandle> {
    let image = eframe::icon_data::from_png_bytes(bytes).ok()?;
    Some(ctx.load_texture(
        name,
        ColorImage::from_rgba_unmultiplied(
            [image.width as usize, image.height as usize],
            &image.rgba,
        ),
        TextureOptions::LINEAR,
    ))
}

fn bold_family() -> FontFamily {
    FontFamily::Name("Ubuntu Bold".into())
}

fn heading(label: impl Into<String>, size: f32) -> RichText {
    RichText::new(label)
        .font(FontId::new(size, bold_family()))
        .color(WHITE)
}

fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    for (name, data, family) in [
        (
            "Ubuntu",
            &include_bytes!("../assets/fonts/Ubuntu-Regular.ttf")[..],
            FontFamily::Proportional,
        ),
        (
            "IBM Plex Mono",
            &include_bytes!("../assets/fonts/IBMPlexMono-Regular.ttf")[..],
            FontFamily::Monospace,
        ),
        (
            "Ubuntu Bold",
            &include_bytes!("../assets/fonts/Ubuntu-Bold.ttf")[..],
            bold_family(),
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), FontData::from_static(data).into());
        let fallback = fonts
            .families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default();
        fonts
            .families
            .entry(family)
            .or_insert(fallback)
            .insert(0, name.into());
    }
    ctx.set_fonts(fonts);
}

fn directory() -> std::io::Result<PathBuf> {
    directories::ProjectDirs::from("io", "Waymark", "Waymark")
        .map(|dirs| dirs.data_local_dir().join("exports"))
        .filter(|path| path.is_absolute())
        .ok_or_else(|| std::io::Error::other("Cannot locate your application data directory"))
}
fn save(data: &[&Entry]) -> std::io::Result<PathBuf> {
    if data.is_empty() {
        return Err(std::io::Error::other("No matching events to export"));
    }
    let dir = directory()?;
    std::fs::create_dir_all(&dir).map_err(|error| {
        std::io::Error::new(error.kind(), format!("{} · {error}", dir.display()))
    })?;
    let path = dir.join(format!(
        "Waymark-{}.jsonl",
        Local::now().format("%Y%m%d-%H%M%S-%3f")
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = std::io::BufWriter::new(options.open(&path)?);
    for e in data {
        serde_json::to_writer(&mut file, e)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    Ok(path)
}

fn load_log(path: &std::path::Path) -> std::io::Result<Vec<Entry>> {
    use std::io::BufRead;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > 128 * 1024 * 1024 {
        return Err(std::io::Error::other("File exceeds 128 MB"));
    }
    let mut events = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let e: Entry = serde_json::from_str(&line?)?;
        if !(0..=253402300799999).contains(&e.time) || events.len() >= 100000 {
            return Err(std::io::Error::other(
                "Invalid timestamp or over 100,000 events",
            ));
        }
        events.push(e);
    }
    if events.is_empty() {
        return Err(std::io::Error::other("Empty event log"));
    }
    events.sort_by_key(|e| e.time);
    Ok(events)
}
enum ExportFeedback {
    Saved {
        path: PathBuf,
        count: usize,
        folder_error: Option<String>,
    },
    Failed(String),
}

pub struct Desk {
    inspector: requests::Inspector,
    ownership: ownership::Lookup,
    view: View,
    last_flow: std::time::Instant,
    cursor: usize,
    replay: bool,

    rx: Receiver<Msg>,
    fast: Receiver<Entry>,
    _trace: Option<tracing::TraceHandle>,
    #[cfg(target_os = "linux")]
    dns: dns::Monitor,
    tray: native::Tray,
    status: [String; 3],
    names: Processes,
    icons: HashMap<String, Option<TextureHandle>>,
    logo: Option<TextureHandle>,
    filter_icon: Option<TextureHandle>,
    owner_icon: Option<TextureHandle>,
    rows: VecDeque<Entry>,
    fire: VecDeque<Entry>,
    frozen: Option<Vec<Entry>>,
    pid: u32,
    selected: String,
    filter: usize,
    rules: bool,
    query: String,
    result_filter: Option<String>,
    newest_first: bool,
    search: String,
    details: Option<Entry>,
    related: bool,
    alerts: bool,
    last: Option<Entry>,
    message: String,
    export_requested: bool,
    export_feedback: Option<ExportFeedback>,
    span: i64,
}

#[derive(PartialEq)]
enum View {
    Activity,
    FindOwner,
}

impl Desk {
    pub fn new(cc: &eframe::CreationContext, find_owner: bool) -> Self {
        install_fonts(&cc.egui_ctx);
        let mut v = Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = BG;
        v.widgets.noninteractive.fg_stroke.color = WHITE;
        v.menu_corner_radius = 8.into();
        v.widgets.inactive.bg_fill = SURFACE;
        v.widgets.inactive.weak_bg_fill = SURFACE;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        v.widgets.hovered.bg_fill = RAISED;
        v.widgets.hovered.weak_bg_fill = RAISED;
        v.widgets.active.bg_fill = TINT;
        v.selection.bg_fill = TINT;
        for visuals in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
        ] {
            visuals.corner_radius = 7.into();
            visuals.fg_stroke.color = WHITE;
        }
        cc.egui_ctx.set_visuals(v);
        cc.egui_ctx.style_mut(|s| {
            s.spacing.button_padding = vec2(10., 6.);
            s.spacing.interact_size.y = 28.;
            s.text_styles
                .insert(TextStyle::Body, FontId::proportional(13.));
            s.text_styles
                .insert(TextStyle::Button, FontId::proportional(13.));
        });
        let (tx, rx) = mpsc::sync_channel(2048);
        let other = tx.clone();
        let tray = native::Tray::new(cc);
        let hwnd = tray.window();
        thread::spawn(move || firewall::listen(other, hwnd));
        thread::spawn(move || native::watch(tx));
        let (sender, fast) = mpsc::sync_channel(8000);
        #[cfg(target_os = "linux")]
        let dns = dns::Monitor::start(sender.clone());
        let trace = tracing::start(sender);
        #[cfg(target_os = "windows")]
        let status = match &trace {
            Ok(_) => tracing::active_description().into(),
            Err(err) => {
                if native::elevated() {
                    format!("ETW unavailable: {err}")
                } else {
                    "Basic mode • Run as administrator for DNS, files and registry".into()
                }
            }
        };
        #[cfg(not(target_os = "windows"))]
        let status = match &trace {
            Ok(_) => tracing::active_description().into(),
            Err(err) => format!("Open-file sampling unavailable: {err}"),
        };
        Self {
            inspector: Default::default(),
            ownership: Default::default(),
            view: if find_owner {
                View::FindOwner
            } else {
                View::Activity
            },
            last_flow: std::time::Instant::now(),
            rx,
            fast,
            _trace: trace.ok(),
            #[cfg(target_os = "linux")]
            dns,
            tray,
            status: ["Firewall starting".into(), "Sampling".into(), status],
            names: HashMap::new(),
            icons: HashMap::new(),
            logo: texture(&cc.egui_ctx, LOGO, "Waymark logo"),
            filter_icon: texture(
                &cc.egui_ctx,
                include_bytes!("../assets/filter.png"),
                "Filter",
            ),
            owner_icon: texture(
                &cc.egui_ctx,
                include_bytes!("../assets/find-owner.png"),
                "Find owner",
            ),
            rows: VecDeque::new(),
            fire: VecDeque::new(),
            frozen: None,
            cursor: 0,
            replay: false,
            pid: 0,
            selected: "All processes".into(),
            filter: 0,
            rules: false,
            search: String::new(),
            query: String::new(),
            result_filter: None,
            newest_first: true,
            details: None,
            related: false,
            alerts: true,
            last: None,
            message: String::new(),
            export_requested: false,
            export_feedback: None,
            span: 0,
        }
    }
    fn replay_file(&mut self, path: &std::path::Path, filter: usize) {
        match load_log(path) {
            Ok(events) => {
                self.clear_filters();
                self.filter = filter;
                self.cursor = events.len();
                self.details = None;
                self.related = false;
                self.message = if filter != 0 && !events.iter().any(|e| e.kind == TYPES[filter]) {
                    format!("This capture contains no {} events", TYPES[filter])
                } else {
                    "Reviewing saved events".into()
                };
                self.frozen = Some(events);
                self.replay = true;
                self.view = View::Activity;
            }
            Err(err) => self.message = format!("Cannot load log: {err}"),
        }
    }
    fn open_replay(&mut self, filter: usize) {
        match directory() {
            Ok(dir) => {
                if let Some(path) = native::choose_log(self.tray.window(), &dir) {
                    self.replay_file(&path, filter);
                }
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn ingest(&mut self, mut e: Entry) {
        if e.app.is_empty() {
            e.app = self
                .names
                .get(&e.pid)
                .map(|x| x.0.clone())
                .unwrap_or_else(|| format!("PID {}", e.pid));
        }
        if e.kind == "Firewall" {
            if e.alert {
                self.last = Some(e.clone());
            }
            self.fire.push_front(e);
            self.fire.truncate(2000);
        } else {
            self.rows.push_front(e);
            self.rows.truncate(20000);
        }
    }
    fn select(&mut self, pid: u32, name: String) {
        self.pid = pid;
        self.selected = name;
        if !self.replay {
            tracing::SELECTED.store(pid, Relaxed);
        }
    }

    fn clear_filters(&mut self) {
        self.select(0, "All processes".into());
        self.filter = 0;
        self.rules = false;
        self.span = 0;
        self.query.clear();
        self.result_filter = None;
    }

    fn capture_status(&mut self, ui: &mut Ui) {
        match TYPES[self.filter] {
            "Firewall" => {
                let mut status = self.status[0].split(" • ");
                let state = status.next().unwrap_or_default();
                let coverage = match status.next() {
                    Some(source) if state != "Firewall unavailable" => {
                        format!("{state} • {source}")
                    }
                    _ => state.into(),
                };
                ui.colored_label(DIM, coverage)
                    .on_hover_text(&self.status[0]);
            }
            #[cfg(target_os = "linux")]
            "DNS" => {
                ui.horizontal_wrapped(|ui| {
                    match self.dns.status() {
                        dns::Status::Connecting => {
                            ui.colored_label(DIM, "Connecting to systemd-resolved…");
                        }
                        dns::Status::AuthorizationRequired(reason) => {
                            if ui.button("Authorize DNS monitoring").on_hover_text(
                                "Ask your desktop to authorize access to system-wide DNS lookups.",
                            ).clicked() {
                                self.dns.authorize();
                            }
                            ui.colored_label(DIM, reason);
                        }
                        dns::Status::Authorizing => {
                            ui.colored_label(DIM, "Waiting for desktop authorization…");
                        }
                        dns::Status::Active => {
                            ui.colored_label(
                                DIM,
                                "Monitoring system-wide lookups via systemd-resolved",
                            );
                        }
                        dns::Status::Unavailable(reason) => {
                            ui.colored_label(DIM, format!("DNS source unavailable • {reason}"));
                        }
                    }
                    if self.pid != 0 && ui.button("Show system-wide DNS").clicked() {
                        let filter = self.filter;
                        self.select(0, "All processes".into());
                        self.filter = filter;
                    }
                });
            }
            #[cfg(target_os = "macos")]
            "DNS" => {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Open DNS capture…").clicked() {
                        self.open_replay(self.filter);
                    }
                    ui.colored_label(
                        DIM,
                        "Open or drop a Waymark JSONL capture containing DNS events.",
                    );
                });
            }
            #[cfg(not(target_os = "windows"))]
            "Registry" => {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Open Registry capture…").clicked() {
                        self.open_replay(self.filter);
                    }
                    ui.colored_label(DIM, "Open or drop a Windows Waymark JSONL capture to inspect its Registry events.");
                });
            }
            #[cfg(target_os = "windows")]
            "DNS" | "Registry" if self._trace.is_none() => {
                ui.colored_label(DIM, &self.status[2]);
            }
            #[cfg(target_os = "windows")]
            "Registry" if self.pid == 0 => {
                ui.colored_label(DIM, "Select a process to capture its registry events.");
            }
            "Files" if !cfg!(target_os = "windows") => {
                ui.colored_label(
                    DIM,
                    "Select a process to sample its open files. Reads and writes are not captured; short-lived file opens can be missed.",
                );
            }
            _ => {}
        }
    }

    fn top(&mut self, ctx: &Context) {
        TopBottomPanel::top("top")
            .frame(panel(SIDEBAR, 20, 12))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.set_height(35.);
                    if let Some(logo) = &self.logo {
                        ui.image((logo.id(), Vec2::splat(31.)));
                    }
                    ui.label(heading("Waymark", 21.));
                    ui.add_space(10.);
                    if ui
                        .add(Button::new("Activity").selected(self.view == View::Activity))
                        .clicked()
                    {
                        self.view = View::Activity;
                    }
                    let label = RichText::new("Find owner");
                    let owner_tab = match &self.owner_icon {
                        Some(icon) => Button::image_and_text((icon.id(), Vec2::splat(15.)), label),
                        None => Button::new(label),
                    };
                    if ui
                        .add(owner_tab.selected(self.view == View::FindOwner))
                        .on_hover_text("Look up a TCP listener, UDP socket, or file in use")
                        .clicked()
                    {
                        self.view = View::FindOwner;
                    }
                    ui.add_space(6.);
                    if native::elevated() {
                        badge(ui, "Administrator", RAISED, WARN);
                    }
                    match (&self.frozen, self.replay) {
                        (_, true) => badge(ui, "Replay", RAISED, WARN),
                        (Some(_), false) => badge(ui, "Paused view", RAISED, WARN),
                        (None, false) => {
                            Frame::new()
                                .fill(TINT)
                                .corner_radius(5)
                                .inner_margin(Margin::symmetric(8, 4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        dot(ui, MINT);
                                        ui.label(
                                            RichText::new("Live capture").size(11.).color(MINT),
                                        );
                                    })
                                });
                        }
                    }
                    if self.view == View::FindOwner {
                        return;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(primary("Export view"))
                            .on_hover_text(
                                "Save the filtered Event Log as JSONL in the exports folder",
                            )
                            .clicked()
                        {
                            self.export_requested = true;
                        }
                        if ui
                            .button(if self.frozen.is_none() {
                                "Pause view"
                            } else {
                                "Resume"
                            })
                            .clicked()
                        {
                            self.message.clear();
                            if self.frozen.is_none() {
                                self.frozen =
                                    Some(self.fire.iter().chain(&self.rows).cloned().collect());
                            } else {
                                self.frozen = None;
                                if self.replay {
                                    self.replay = false;
                                    self.clear_filters();
                                    self.details = None;
                                    self.related = false;
                                }
                            }
                        }
                        if ui
                            .button("Replay")
                            .on_hover_text("Select a Waymark or Trace JSONL export")
                            .clicked()
                        {
                            self.open_replay(0);
                        }
                        if ui
                            .button("Requests")
                            .on_hover_text(
                                "Inspect HTTP requests and responses from HAR or a live HTTP log",
                            )
                            .clicked()
                        {
                            self.inspector.open = true;
                        }
                    });
                });
                if let Some(event) = self.last.clone() {
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Dismiss").clicked() {
                            self.last = None;
                        }
                        if ui
                            .link(
                                RichText::new(format!(
                                    "{}  {}  {}",
                                    event.stamp(false),
                                    event.op,
                                    event.target
                                ))
                                .color(RED),
                            )
                            .clicked()
                        {
                            self.clear_filters();
                            self.view = View::Activity;
                            self.filter = 1;
                            self.details = Some(event);
                            self.related = false;
                        }
                    });
                }
            });
        TopBottomPanel::bottom("status")
            .frame(panel(SIDEBAR, 18, 5))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(crate::platform_name()).strong().size(11.));
                    ui.label(RichText::new(&self.status[1]).color(DIM).size(11.));
                    if ui.small_button("Open exports").clicked()
                        && let Err(error) = directory().and_then(|dir| native::open_folder(&dir))
                    {
                        self.message = error.to_string();
                    }
                    if !self.message.is_empty() && ui.link(&self.message).clicked() {
                        self.message.clear();
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let drops = tracing::DROPPED.load(Relaxed);
                        if drops == 0 {
                            ui.label(RichText::new("No events dropped").color(DIM).size(11.));
                        } else {
                            ui.colored_label(RED, format!("{drops} capture events dropped"));
                        }
                    });
                });
            });
    }
}
impl eframe::App for Desk {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(if ctx.input(|i| i.focused) {
            45
        } else {
            220
        }));
        for _ in 0..3000 {
            match self.rx.try_recv() {
                Ok(Msg::Snapshot(n)) => {
                    self.names = n;
                }
                Ok(Msg::Warning(s)) => self.message = s,
                Ok(Msg::Status(i, s)) => self.status[i] = s,
                Ok(Msg::Event(e)) => self.ingest(e),
                Err(_) => break,
            }
        }
        for _ in 0..2000 {
            if let Ok(e) = self.fast.try_recv() {
                self.ingest(e)
            } else {
                break;
            }
        }
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            let filter = if matches!(TYPES[self.filter], "DNS" | "Registry") {
                self.filter
            } else {
                0
            };
            self.replay_file(&path, filter);
        }
        if self.last_flow.elapsed() >= Duration::from_secs(1) {
            for event in tracing::drain() {
                self.ingest(event);
            }
            self.last_flow = std::time::Instant::now();
        }
        self.top(ctx);
        if self.view == View::Activity {
            self.sidebar(ctx);
            self.event_details(ctx);
        }
        CentralPanel::default()
            .frame(panel(BG, 24, 20))
            .show(ctx, |ui| {
                if self.view == View::Activity {
                    self.event_log(ui);
                } else if let Some(pid) =
                    self.ownership
                        .show(ui, self.tray.window(), &self.names, self.replay)
                    && let Some((name, _)) = self.names.get(&pid)
                {
                    let name = name.clone();
                    self.clear_filters();
                    self.select(pid, name);
                    self.details = None;
                    self.related = false;
                    self.view = View::Activity;
                    ctx.request_repaint();
                }
            });
        self.inspector.show(ctx, self.tray.window());
    }
}

#[test]
fn roundtrip() {
    let e = Entry::new(
        "Firewall",
        "setup.exe",
        0,
        "Rule added",
        "Test".into(),
        "Recorded",
    );
    let f = std::env::temp_dir().join(format!("waymark-test-{}.jsonl", std::process::id()));
    std::fs::File::create_new(&f)
        .unwrap()
        .write_all(&serde_json::to_vec(&e).unwrap())
        .unwrap();
    let data = load_log(&f).unwrap();
    std::fs::remove_file(&f).unwrap();
    assert_eq!(data[0].time, e.time);
    assert_eq!(data[0].target, "Test");
    assert!(!data[0].alert);
}
