use super::*;
use std::{
    cmp::Reverse,
    collections::BTreeSet,
    net::{Ipv6Addr, SocketAddr},
};

const TIME_RANGES: [(i64, &str); 3] = [
    (0, "Retained events"),
    (30, "Last 30 seconds"),
    (300, "Last 5 minutes"),
];
const RELATED_WINDOW_MS: u64 = 300_000;
const RELATED_LIMIT: usize = 32;

fn time_label(span: i64) -> &'static str {
    TIME_RANGES
        .iter()
        .find(|(seconds, _)| *seconds == span)
        .map_or(TIME_RANGES[0].1, |(_, label)| *label)
}

struct LogFilter<'a> {
    kind: &'a str,
    process: Option<(u32, &'a str)>,
    result: Option<&'a str>,
    earliest: Option<i64>,
    query: &'a str,
    rules_only: bool,
}

impl LogFilter<'_> {
    fn matches(&self, event: &Entry) -> bool {
        (self.kind == "All" || event.kind == self.kind)
            && self.process.is_none_or(|(pid, name)| {
                (event.pid == pid && event.app == name)
                    || (event.kind == "Firewall" && event.app.eq_ignore_ascii_case(name))
            })
            && self.result.is_none_or(|result| event.result == result)
            && self.earliest.is_none_or(|earliest| event.time >= earliest)
            && (!self.rules_only || event.op.to_lowercase().contains("rule"))
            && (self.query.is_empty()
                || [
                    &event.app,
                    &event.kind,
                    &event.target,
                    &event.op,
                    &event.detail,
                    &event.result,
                ]
                .iter()
                .any(|field| field.to_lowercase().contains(self.query))
                || (event.pid != 0 && event.pid.to_string().contains(self.query)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Endpoints<'a> {
    local: &'a str,
    remote: &'a str,
}

fn detail_field<'a>(event: &'a Entry, field: &str) -> Option<&'a str> {
    // Collectors put their structured metadata before the first blank line.
    event
        .detail
        .lines()
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(field))
        .map(str::trim)
}

fn valid_endpoint(endpoint: &str) -> bool {
    if endpoint.parse::<SocketAddr>().is_ok() {
        return true;
    }
    // macOS records link-local IPv6 scopes by interface name, e.g. %en0.
    let Some((address, port)) = endpoint
        .strip_prefix('[')
        .and_then(|endpoint| endpoint.rsplit_once("]:"))
    else {
        return false;
    };
    let Some((address, scope)) = address.split_once('%') else {
        return false;
    };
    address.parse::<Ipv6Addr>().is_ok()
        && port.parse::<u16>().is_ok()
        && !scope.is_empty()
        && scope
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

fn tcp_endpoints(event: &Entry) -> Option<Endpoints<'_>> {
    // Match the snapshot metadata used by current collectors and existing exports.
    // ETW, DNS, HTTP, and events without an owner are outside this correlation.
    if event.kind != "Network"
        || event.pid == 0
        || !matches!(
            event.op.as_str(),
            "TCP active" | "TCP observed" | "TCP no longer observed" | "TCP opened" | "TCP ended"
        )
    {
        return None;
    }
    let local = detail_field(event, "Local endpoint:")?;
    let remote = detail_field(event, "Remote endpoint:")?;
    (event.target == remote && valid_endpoint(local) && valid_endpoint(remote))
        .then_some(Endpoints { local, remote })
}

fn related_events<'a>(
    selected: &Entry,
    endpoints: Endpoints<'_>,
    rows: impl IntoIterator<Item = &'a Entry>,
) -> Vec<&'a Entry> {
    let mut matched: Vec<_> = rows
        .into_iter()
        .filter(|row| {
            row.pid == selected.pid
                && row.app == selected.app
                && row.time.abs_diff(selected.time) <= RELATED_WINDOW_MS
                && tcp_endpoints(row) == Some(endpoints)
        })
        .collect();
    if matched.len() > RELATED_LIMIT {
        matched.sort_by_key(|row| (*row != selected, row.time.abs_diff(selected.time)));
        matched.truncate(RELATED_LIMIT);
    }
    matched.sort_by_key(|row| row.time);
    matched
}

impl Desk {
    fn history(&self) -> impl Iterator<Item = &Entry> {
        self.frozen
            .as_ref()
            .into_iter()
            .flat_map(|events| {
                events[..if self.replay {
                    self.cursor
                } else {
                    events.len()
                }]
                    .iter()
            })
            .chain(
                self.frozen
                    .is_none()
                    .then_some(self.fire.iter().chain(&self.rows))
                    .into_iter()
                    .flatten(),
            )
    }

    fn process_choices(&self, include_history: bool) -> Vec<(u32, String)> {
        let q = self.search.trim().to_lowercase();
        let mut rows: BTreeSet<_> = if self.replay {
            BTreeSet::new()
        } else {
            self.names
                .iter()
                .map(|(&pid, (name, _))| (pid, name.as_str()))
                .collect()
        };
        if self.replay || include_history {
            rows.extend(
                self.history()
                    .filter(|event| event.pid != 0)
                    .map(|event| (event.pid, event.app.as_str())),
            );
        }
        let mut choices: Vec<_> = rows
            .into_iter()
            .filter(|(pid, name)| {
                q.is_empty() || name.to_lowercase().contains(&q) || pid.to_string().contains(&q)
            })
            .map(|(pid, name)| (pid, name.to_owned()))
            .collect();
        choices.sort_by_cached_key(|(pid, name)| (name.to_lowercase(), *pid));
        choices
    }

    pub(super) fn sidebar(&mut self, ctx: &Context) {
        let narrow = ctx.screen_rect().width() < 1160.;
        SidePanel::left("processes")
            .resizable(true)
            .default_width(220.)
            .width_range(164.0..=if narrow { 174. } else { 295. })
            .frame(panel(SIDEBAR, 16, 20))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(heading("Processes", 17.));
                    if !self.replay {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(self.names.len().to_string())
                                    .monospace()
                                    .color(DIM)
                                    .size(12.),
                            );
                        });
                    }
                });
                ui.add_space(4.);
                ui.add_sized(
                    [ui.available_width(), 34.],
                    TextEdit::singleline(&mut self.search).hint_text("Find process or PID"),
                );
                ui.add_space(4.);
                if ui
                    .add_sized(
                        [ui.available_width(), 34.],
                        Button::new("All processes").selected(self.pid == 0),
                    )
                    .clicked()
                {
                    self.select(0, "All processes".into());
                }
                ui.add_space(5.);
                let choices = self.process_choices(false);
                ui.spacing_mut().item_spacing.y = 0.;
                ScrollArea::vertical()
                    .id_salt("process-list")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - 150.).max(60.))
                    .show_rows(ui, 44., choices.len(), |ui, range| {
                        for i in range {
                            let (pid, name) = &choices[i];
                            let (r, hit) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 44.),
                                Sense::click(),
                            );
                            let p = ui.painter_at(r);
                            let selected = self.pid == *pid && self.selected == *name;
                            if selected || hit.hovered() {
                                p.rect_filled(r, 7., if selected { TINT } else { SURFACE });
                            }
                            let glyph = Rect::from_center_size(
                                r.left_center() + vec2(19., 0.),
                                Vec2::splat(29.),
                            );
                            if self.icons.len() >= 512 {
                                self.icons.clear();
                            }
                            let icon = if self.replay {
                                None
                            } else {
                                self.icons
                                    .entry(name.clone())
                                    .or_insert_with(|| {
                                        native::icon(*pid).map(|img| {
                                            ctx.load_texture(name, img, TextureOptions::LINEAR)
                                        })
                                    })
                                    .as_ref()
                            };
                            if let Some(icon) = icon {
                                p.image(
                                    icon.id(),
                                    glyph,
                                    Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
                                    WHITE,
                                );
                            } else {
                                p.rect_filled(glyph, 7., RAISED);
                                p.text(
                                    glyph.center(),
                                    Align2::CENTER_CENTER,
                                    name.chars()
                                        .next()
                                        .unwrap_or('?')
                                        .to_uppercase()
                                        .to_string(),
                                    FontId::proportional(13.),
                                    MINT,
                                );
                            }
                            cell(
                                &p,
                                r.left_center() + vec2(41., -8.),
                                name,
                                r.width() - 46.,
                                13.,
                                WHITE,
                                false,
                            );
                            cell(
                                &p,
                                r.left_center() + vec2(41., 9.),
                                &format!("PID {pid}"),
                                r.width() - 46.,
                                10.,
                                DIM,
                                true,
                            );
                            if hit.on_hover_text(format!("{name} · PID {pid}")).clicked() {
                                self.select(*pid, name.clone());
                            }
                        }
                    });
                ui.add_space(8.);
                ui.separator();
                ui.spacing_mut().item_spacing.y = 5.;
                ui.label(RichText::new("Capture sources").strong().size(13.));
                let tcp_active = self.status[1].starts_with("TCP + processes");
                source_status(
                    ui,
                    "TCP + processes",
                    if tcp_active { "Active" } else { "Limited" },
                    if tcp_active { MINT } else { WARN },
                )
                .on_hover_text(&self.status[1]);
                #[cfg(target_os = "linux")]
                {
                    let dns_active = matches!(self.dns.status(), dns::Status::Active);
                    if source_status(
                        ui,
                        "DNS resolver",
                        if dns_active { "Active" } else { "Limited" },
                        if dns_active { MINT } else { WARN },
                    )
                    .on_hover_text("Open DNS events and source status")
                    .clicked()
                    {
                        self.clear_filters();
                        self.filter = 3;
                    }
                }
                let status = &self.status[0];
                let (label, tone) = if status.starts_with("Firewall live")
                    || status.starts_with("Firewall polling")
                {
                    ("Active", MINT)
                } else if status.starts_with("Firewall partial") {
                    ("Partial", WARN)
                } else if status.starts_with("Firewall starting") {
                    ("Starting", DIM)
                } else {
                    ("Unavailable", RED)
                };
                if source_status(ui, "Firewall", label, tone)
                    .on_hover_text(status)
                    .clicked()
                {
                    self.clear_filters();
                    self.filter = 1;
                }
                ui.menu_button("Capture options", |ui| {
                    if ui.checkbox(&mut self.alerts, "Firewall alerts").changed() {
                        firewall::ALERTS.store(self.alerts, Relaxed);
                    }
                    if ui.button("Test alert").clicked() {
                        self.message = if self.tray.alert(
                            "Waymark • Test alert",
                            "Firewall notifications are enabled for this test.",
                        ) {
                            "Notification sent to the desktop"
                        } else {
                            "Desktop notification unavailable"
                        }
                        .into();
                        ui.close_menu();
                    }
                });
            });
    }

    fn type_options(&mut self, ui: &mut Ui) {
        for (i, label) in TYPES.iter().enumerate() {
            if ui.selectable_value(&mut self.filter, i, *label).clicked() {
                ui.close_menu();
            }
        }
    }

    fn process_options(&mut self, ui: &mut Ui) {
        ui.add(TextEdit::singleline(&mut self.search).hint_text("Find process or PID"));
        if ui
            .selectable_label(self.pid == 0, "All processes")
            .clicked()
        {
            self.select(0, "All processes".into());
            ui.close_menu();
        }
        let choices = self.process_choices(true);
        ScrollArea::vertical()
            .id_salt("process-filter")
            .max_height(280.)
            .show_rows(ui, 26., choices.len(), |ui, range| {
                for i in range {
                    let (pid, name) = &choices[i];
                    if ui
                        .selectable_label(
                            self.pid == *pid && self.selected == *name,
                            format!("{name} · {pid}"),
                        )
                        .clicked()
                    {
                        self.select(*pid, name.clone());
                        ui.close_menu();
                    }
                }
            });
    }

    fn result_options(&mut self, ui: &mut Ui) {
        if ui
            .selectable_label(self.result_filter.is_none(), "Any result")
            .clicked()
        {
            self.result_filter = None;
            ui.close_menu();
        }
        let results: BTreeSet<_> = self
            .history()
            .map(|e| e.result.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        let mut results: Vec<_> = results.into_iter().map(str::to_owned).collect();
        if let Some(selected) = &self.result_filter
            && !results.contains(selected)
        {
            results.push(selected.clone());
        }
        ScrollArea::vertical()
            .id_salt("result-options")
            .max_height(230.)
            .show_rows(ui, 26., results.len(), |ui, range| {
                for i in range {
                    if ui
                        .selectable_label(
                            self.result_filter.as_ref() == Some(&results[i]),
                            &results[i],
                        )
                        .clicked()
                    {
                        self.result_filter = Some(results[i].clone());
                        ui.close_menu();
                    }
                }
            });
    }

    fn time_options(&mut self, ui: &mut Ui) {
        for (seconds, label) in TIME_RANGES {
            if ui
                .selectable_value(&mut self.span, seconds, label)
                .clicked()
            {
                ui.close_menu();
            }
        }
    }

    fn event_search(&mut self, ui: &mut Ui, width: f32) {
        let search = ui.add_sized(
            [width, 34.],
            TextEdit::singleline(&mut self.query).hint_text("Search PID, path, host…"),
        );
        if !ui.ctx().wants_keyboard_input() && ui.input(|i| i.key_pressed(Key::Slash)) {
            search.request_focus();
        }
    }

    fn filter_controls(&mut self, ui: &mut Ui, width: f32) {
        let narrow = width < 720.;
        if narrow {
            self.event_search(ui, (width * 0.62).clamp(154., 304.));
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = 34.;
            if !narrow {
                let fraction = if self.pid != 0 || self.span != 0 || self.result_filter.is_some() {
                    0.265
                } else {
                    0.30
                };
                self.event_search(ui, (width * fraction).clamp(154., 244.));
            }
            ComboBox::from_id_salt("type-filter")
                .width(if narrow { 94. } else { 116. })
                .selected_text(format!("Type: {}", TYPES[self.filter]))
                .show_ui(ui, |ui| self.type_options(ui));
            ComboBox::from_id_salt("process-filter-menu")
                .width(if narrow { 73. } else { 85. })
                .selected_text(if self.pid == 0 {
                    "Process".into()
                } else {
                    format!("PID {}", self.pid)
                })
                .show_ui(ui, |ui| self.process_options(ui));
            ComboBox::from_id_salt("result-filter")
                .width(if narrow { 64. } else { 72. })
                .selected_text(if self.result_filter.is_some() {
                    "Result set"
                } else {
                    "Result"
                })
                .show_ui(ui, |ui| self.result_options(ui));
            ComboBox::from_id_salt("time-range-filter")
                .width(if narrow { 82. } else { 98. })
                .selected_text(if narrow || self.span == 0 {
                    "Time range"
                } else {
                    time_label(self.span)
                })
                .show_ui(ui, |ui| self.time_options(ui));
            let filters = self.filter_icon.as_ref().map_or_else(
                || primary("Filters"),
                |icon| {
                    Button::image_and_text(
                        (icon.id(), Vec2::splat(14.)),
                        RichText::new("Filters").color(INK).strong(),
                    )
                    .fill(MINT)
                    .stroke(Stroke::NONE)
                    .min_size(vec2(0., 34.))
                },
            );
            menu::menu_custom_button(ui, filters, |ui| {
                ui.menu_button("Event type", |ui| self.type_options(ui));
                ui.menu_button("Process", |ui| self.process_options(ui));
                ui.menu_button("Result", |ui| self.result_options(ui));
                ui.menu_button("Time range", |ui| self.time_options(ui));
                if ui.button("Clear all").clicked() {
                    self.clear_filters();
                    ui.close_menu();
                }
            });
        });
        let rules_only = self.filter == 1 && self.rules;
        let active = self.filter != 0
            || self.pid != 0
            || self.result_filter.is_some()
            || self.span != 0
            || !self.query.trim().is_empty()
            || rules_only;
        ui.horizontal_wrapped(|ui| {
            ui.set_min_height(28.);
            if active {
                ui.label(RichText::new("Active filters").color(DIM).size(12.));
                if self.filter != 0
                    && ui
                        .small_button(format!("{}  ×", TYPES[self.filter]))
                        .clicked()
                {
                    self.filter = 0;
                    self.rules = false;
                }
                if self.pid != 0 && ui.small_button(format!("PID {}  ×", self.pid)).clicked() {
                    self.select(0, "All processes".into());
                }
                if let Some(result) = &self.result_filter
                    && ui.small_button(format!("{result}  ×")).clicked()
                {
                    self.result_filter = None;
                }
                if self.span != 0
                    && ui
                        .small_button(format!("{}  ×", time_label(self.span)))
                        .clicked()
                {
                    self.span = 0;
                }
                if !self.query.trim().is_empty() && ui.small_button("Search  ×").clicked() {
                    self.query.clear();
                }
                if rules_only && ui.small_button("Rules only  ×").clicked() {
                    self.rules = false;
                }
                if ui.link(RichText::new("Clear all").color(MINT)).clicked() {
                    self.clear_filters();
                }
            } else {
                ui.label(
                    RichText::new("All processes  ·  Retained events")
                        .color(DIM)
                        .size(12.),
                );
            }
        });
        if self.filter == 1 && (self.replay || cfg!(target_os = "windows")) {
            ui.checkbox(&mut self.rules, "Rules only");
        }
    }

    pub(super) fn event_log(&mut self, ui: &mut Ui) {
        let export_requested = std::mem::take(&mut self.export_requested);
        let width = ui.available_width();
        ui.add_space(2.);
        let count_slot = ui
            .horizontal(|ui| {
                ui.label(heading("Event Log", 33.));
                let (count_slot, _) = ui.allocate_exact_size(vec2(96., 23.), Sense::hover());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .small_button(if self.newest_first {
                            "Newest first"
                        } else {
                            "Oldest first"
                        })
                        .clicked()
                    {
                        self.newest_first = !self.newest_first;
                    }
                });
                count_slot
            })
            .inner;
        ui.add_space(8.);
        self.filter_controls(ui, width);
        self.show_export_feedback(ui);
        if !self.replay {
            self.capture_status(ui);
        }
        if self.replay
            && let Some(entries) = &self.frozen
        {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(entries[self.cursor - 1].stamp(true))
                        .monospace()
                        .color(SUB)
                        .size(11.),
                );
                ui.add(Slider::new(&mut self.cursor, 1..=entries.len()).text("events"));
            });
        }
        ui.add_space(8.);
        let query = self.query.trim().to_lowercase();
        let rows: Vec<_> = self.history().collect();
        let total = rows.len();
        let reference = if self.frozen.is_some() {
            rows.iter().map(|e| e.time).max().unwrap_or_default()
        } else {
            Local::now().timestamp_millis()
        };
        let filters = LogFilter {
            kind: TYPES[self.filter],
            process: (self.pid != 0).then_some((self.pid, &self.selected)),
            result: self.result_filter.as_deref(),
            earliest: (self.span != 0).then_some(reference - self.span * 1000),
            query: &query,
            rules_only: self.filter == 1 && self.rules,
        };
        let mut shown: Vec<_> = rows.into_iter().filter(|e| filters.matches(e)).collect();
        if self.newest_first {
            shown.sort_by_key(|e| Reverse(e.time));
        } else {
            shown.sort_by_key(|e| e.time);
        }
        let match_count = shown.len();
        ui.painter().rect_filled(count_slot, 5., RAISED);
        ui.painter().text(
            count_slot.center(),
            Align2::CENTER_CENTER,
            if match_count == total {
                format!("{total} events")
            } else {
                format!("{match_count} matching")
            },
            FontId::proportional(11.),
            SUB,
        );

        let export = export_requested.then(|| save(&shown));
        let current = self
            .details
            .as_ref()
            .filter(|selected| shown.contains(selected));
        let clicked = table(ui, width, &shown, current, self.newest_first);
        let selection = clicked.or_else(|| {
            current
                .is_none()
                .then(|| shown.first().copied().cloned())
                .flatten()
        });
        let clear_selection = current.is_none() && selection.is_none();
        if let Some(event) = selection {
            if self.details.as_ref() != Some(&event) {
                self.related = false;
            }
            self.details = Some(event);
        } else if clear_selection {
            self.details = None;
            self.related = false;
        }
        if let Some(result) = export {
            self.export_feedback = Some(match result {
                Ok(path) => ExportFeedback::Saved {
                    path,
                    count: match_count,
                    folder_error: None,
                },
                Err(error) => ExportFeedback::Failed(error.to_string()),
            });
            ui.ctx().request_repaint();
        }
        ui.add_space(8.);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{match_count} of {total} retained events"))
                    .size(11.)
                    .monospace()
                    .color(DIM),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("Times shown in local time")
                        .size(11.)
                        .color(DIM),
                );
            });
        });
    }

    fn show_export_feedback(&mut self, ui: &mut Ui) {
        let Some(feedback) = &mut self.export_feedback else {
            return;
        };
        let mut dismiss = false;
        Frame::new()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(8)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                match feedback {
                    ExportFeedback::Saved {
                        path,
                        count,
                        folder_error,
                    } => {
                        ui.horizontal_wrapped(|ui| {
                            let unit = if *count == 1 { "event" } else { "events" };
                            ui.label(
                                heading(format!("Export saved · {count} {unit}"), 13.).color(MINT),
                            );
                            if let Some(folder) = path.parent()
                                && ui.button("Open folder").clicked()
                            {
                                *folder_error = native::open_folder(folder)
                                    .err()
                                    .map(|error| error.to_string());
                            }
                            if ui.button("Copy path").clicked() {
                                ui.ctx().copy_text(path.to_string_lossy().into_owned());
                            }
                            dismiss = ui.small_button("Dismiss").clicked();
                        });
                        ui.add(
                            Label::new(
                                RichText::new(path.to_string_lossy()).monospace().color(SUB),
                            )
                            .wrap()
                            .selectable(true),
                        );
                        if let Some(error) = folder_error {
                            ui.colored_label(WARN, format!("Could not open the folder · {error}"));
                        }
                    }
                    ExportFeedback::Failed(error) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(heading("Export failed", 13.).color(WARN));
                            dismiss = ui.small_button("Dismiss").clicked();
                        });
                        ui.add(Label::new(RichText::new(error.as_str()).color(SUB)).wrap());
                    }
                }
            });
        if dismiss {
            self.export_feedback = None;
        }
        ui.add_space(6.);
    }

    pub(super) fn event_details(&mut self, ctx: &Context) {
        let narrow = ctx.screen_rect().width() < 1160.;
        SidePanel::right("event-details")
            .resizable(true).default_width(360.).width_range(258.0..=if narrow { 275. } else { 420. })
            .frame(panel(PANEL, 22, 20))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if self.related { "Related activity" } else { "Event details" }).strong().size(19.));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.related {
                            if ui.link(RichText::new("Back to details").color(MINT)).clicked() {
                                self.related = false;
                            }
                        } else if let Some(event) = &self.details {
                            ui.label(RichText::new(event.stamp(false)).size(11.).monospace().color(DIM));
                        }
                    });
                });
                ui.add_space(8.);
                ui.separator();
                ui.add_space(8.);
                let Some(event) = self.details.as_ref() else {
                    ui.label(RichText::new("Select a row in the Event Log to inspect it.").color(SUB));
                    return;
                };
                let endpoints = tcp_endpoints(event);
                let mut open_trace = false;
                let mut open_requests = false;
                ScrollArea::vertical().id_salt("event-inspector").auto_shrink([false, false])
                    .show(ui, |ui| {
                        badge(ui, &event.kind, RAISED, color(&event.kind));
                        ui.add_space(7.);
                        ui.label(heading(&event.op, 25.));
                        ui.label(RichText::new(if event.pid == 0 {
                            format!("{} · PID not reported", event.app)
                        } else {
                            format!("{} · PID {}", event.app, event.pid)
                        }).color(SUB));
                        ui.add_space(12.);
                        if self.related && let Some(endpoints) = endpoints {
                            trace(ui, event, endpoints, self.history());
                            return;
                        }
                        if let Some(endpoints) = endpoints {
                            Frame::new().fill(SURFACE).stroke(Stroke::new(1.0_f32, BORDER))
                                .corner_radius(9).inner_margin(14)
                                .show(ui, |ui| {
                                    ui.set_min_width((ui.available_width()).max(0.));
                                    field(ui, "Local endpoint", endpoints.local, true);
                                    ui.add_space(8.);
                                    field(ui, "Remote endpoint", endpoints.remote, true);
                                });
                        } else {
                            field(ui, "Target", &event.target, true);
                        }
                        ui.add_space(15.);
                        field(ui, "RESULT", &event.result, false);
                        ui.add_space(9.);
                        if let Some(source) = detail_field(event, "Source:") {
                            field(ui, "SOURCE", source, false);
                            ui.add_space(9.);
                        }
                        field(ui, "OBSERVATION TIME", &event.stamp(true), true);
                        ui.add_space(12.);
                        ui.separator();
                        ui.add_space(10.);
                        if endpoints.is_some() {
                            if ui.add_sized([ui.available_width(), 34.], primary("View related activity")).clicked() {
                                open_trace = true;
                            }
                            ui.label(RichText::new("Compare observations for the same process and TCP endpoints.").color(SUB));
                            ui.add_space(7.);
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button("Copy details").clicked() {
                                ctx.copy_text(format!("{}\n{} · PID {}\n{}: {}\n{}\n\n{}",
                                    event.stamp(true), event.app, event.pid, event.op, event.target,
                                    event.result, event.detail));
                            }
                            if event.kind == "Network" && ui.small_button("Inspect requests").on_hover_text(
                                "Open a HAR capture or HTTP log to inspect request content.",
                            ).clicked() {
                                open_requests = true;
                            }
                        });
                        if !event.detail.is_empty() {
                            ui.add_space(12.);
                            ui.collapsing("Recorded details", |ui| {
                                ui.add(Label::new(RichText::new(&event.detail).color(SUB)).wrap().selectable(true));
                            });
                        }
                    });
                self.related |= open_trace;
                self.inspector.open |= open_requests;
            });
    }
}

fn source_status(ui: &mut Ui, name: &str, status: &str, tone: Color32) -> Response {
    ui.horizontal(|ui| {
        dot(ui, tone);
        let response =
            ui.add(Label::new(RichText::new(name).color(SUB).size(11.)).sense(Sense::click()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(status).size(11.).color(tone));
        });
        response
    })
    .inner
}

fn field(ui: &mut Ui, label: &str, value: &str, mono: bool) {
    ui.label(RichText::new(label).size(11.).color(DIM));
    let text = if mono {
        RichText::new(value).monospace()
    } else {
        RichText::new(value)
    };
    ui.add(
        Label::new(text.size(13.).color(WHITE))
            .wrap()
            .selectable(true),
    );
}

fn trace<'a>(
    ui: &mut Ui,
    selected: &Entry,
    endpoints: Endpoints<'_>,
    rows: impl Iterator<Item = &'a Entry>,
) {
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(8)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Same PID and TCP endpoints")
                    .color(MINT)
                    .strong(),
            );
            ui.add(
                Label::new(
                    RichText::new(format!("{}  ↔  {}", endpoints.local, endpoints.remote))
                        .monospace()
                        .size(11.)
                        .color(SUB),
                )
                .wrap(),
            );
        });
    ui.add_space(14.);
    ui.label(RichText::new("Observations").strong().size(15.));
    ui.label(
        RichText::new("Within 5 minutes of the selected event")
            .color(DIM)
            .size(11.),
    );
    ui.add_space(5.);
    for entry in related_events(selected, endpoints, rows) {
        let active = entry == selected;
        Frame::new()
            .fill(if active { SELECTED } else { SURFACE })
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(8)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let tone = if active { MINT } else { DIM };
                    dot(ui, tone);
                    ui.label(
                        RichText::new(entry.stamp(false))
                            .monospace()
                            .size(11.)
                            .color(tone),
                    );
                });
                ui.label(RichText::new(&entry.op).strong());
                if active {
                    ui.label(RichText::new("Selected event").size(11.).color(SUB));
                }
            });
        ui.add_space(6.);
    }
    ui.add_space(10.);
    ui.label(RichText::new("Matching samples may represent different connections. Process IDs and local ports can be reused.").size(12.).color(DIM));
}

fn cell(
    p: &Painter,
    position: Pos2,
    value: &str,
    width: f32,
    size: f32,
    tone: Color32,
    mono: bool,
) {
    let font = if mono {
        FontId::monospace(size)
    } else {
        FontId::proportional(size)
    };
    let mut job =
        egui::text::LayoutJob::simple_singleline(value.replace(['\n', '\r'], " "), font, tone);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(1.));
    let g = p.layout_job(job);
    p.galley(position - vec2(0., g.size().y / 2.), g, tone);
}

fn table(
    ui: &mut Ui,
    width: f32,
    rows: &[&Entry],
    selected: Option<&Entry>,
    newest_first: bool,
) -> Option<Entry> {
    let mut picked = None;
    let height = (ui.available_height() - 34.).max(60.);
    let bounds =
        [0.0, 0.145, 0.30, 0.406, 0.59, 0.832, 1.0].map(|x| 12. + x * (width - 24.).max(0.));
    Frame::new().fill(PANEL).corner_radius(9).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.;
        let (header, _) = ui.allocate_exact_size(vec2(width, 35.), Sense::hover());
        ui.painter().rect_filled(
            header,
            CornerRadius {
                nw: 9,
                ne: 9,
                sw: 0,
                se: 0,
            },
            RAISED,
        );
        for (i, label) in [
            "Time",
            "Process / PID",
            "Type",
            "Operation",
            "Target",
            "Result",
        ]
        .into_iter()
        .enumerate()
        {
            cell(
                ui.painter(),
                header.left_center() + vec2(bounds[i], 0.),
                label,
                bounds[i + 1] - bounds[i] - 6.,
                12.,
                SUB,
                false,
            );
        }
        let arrow = header.left_center() + vec2(bounds[0] + 30., 0.);
        let direction = if newest_first { 1. } else { -1. };
        ui.painter().add(Shape::convex_polygon(
            vec![
                arrow + vec2(-3., -2. * direction),
                arrow + vec2(3., -2. * direction),
                arrow + vec2(0., 2. * direction),
            ],
            SUB,
            Stroke::NONE,
        ));
        if rows.is_empty() {
            ui.add_space(20.);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No matching events").strong().size(15.));
                ui.label(RichText::new("Change your filters or wait for activity.").color(DIM));
            });
            ui.add_space(20.);
            return;
        }
        ScrollArea::vertical()
            .id_salt("event-table")
            .max_height((height - 35.).max(30.).min(49. * rows.len() as f32))
            .auto_shrink([false, true])
            .show_rows(ui, 49., rows.len(), |ui, range| {
                for i in range {
                    let event = rows[i];
                    let (r, response) = ui.allocate_exact_size(vec2(width, 49.), Sense::click());
                    let p = ui.painter_at(r);
                    let is_selected = Some(event) == selected;
                    if is_selected || response.hovered() {
                        p.rect_filled(r, 0., if is_selected { SELECTED } else { SURFACE });
                        if is_selected {
                            p.rect_filled(
                                Rect::from_min_size(r.min, vec2(3., r.height())),
                                0.,
                                MINT,
                            );
                        }
                    }
                    p.hline(r.x_range(), r.bottom() - 0.5, Stroke::new(1.0_f32, BORDER));
                    let process = if event.pid == 0 {
                        event.app.clone()
                    } else {
                        format!("{} · {}", event.app, event.pid)
                    };
                    let ts = event.stamp(false);
                    let result_tone = if event.result == "Unavailable" {
                        WARN
                    } else {
                        SUB
                    };
                    let values = [
                        (ts.as_str(), true, SUB),
                        (process.as_str(), false, WHITE),
                        (event.kind.as_str(), false, color(&event.kind)),
                        (event.op.as_str(), false, WHITE),
                        (event.target.as_str(), true, WHITE),
                        (event.result.as_str(), false, result_tone),
                    ];
                    for (i, (value, mono, tone)) in values.into_iter().enumerate() {
                        cell(
                            &p,
                            r.left_center() + vec2(bounds[i], 0.),
                            value,
                            bounds[i + 1] - bounds[i] - 8.,
                            if mono { 11. } else { 12. },
                            tone,
                            mono,
                        );
                    }
                    if response
                        .on_hover_text(format!("{process}\n{}\n{}", event.op, event.target))
                        .clicked()
                    {
                        picked = Some(event.clone());
                    }
                }
            });
    });
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(time: i64, pid: u32, app: &str, local_port: u16) -> Entry {
        let mut e = Entry::new(
            "Network",
            app,
            pid,
            "TCP observed",
            "203.0.113.42:443".into(),
            "Observed",
        );
        e.time = time;
        e.detail = format!(
            "Local endpoint: 192.0.2.17:{local_port}\nRemote endpoint: 203.0.113.42:443\nSource: TCP snapshot"
        );
        e
    }

    #[test]
    fn filters_combine_kind_process_result_time_and_query() {
        let filter = LogFilter {
            kind: "Network",
            process: Some((18422, "firefox")),
            result: Some("Observed"),
            earliest: Some(2000),
            query: "18422",
            rules_only: false,
        };
        let matching = network(2000, 18422, "firefox", 52206);
        assert!(filter.matches(&matching));
        assert!(!filter.matches(&network(1999, 18422, "firefox", 52206)));
        assert!(!filter.matches(&network(2000, 18422, "other", 52206)));
        let mut wrong_result = matching.clone();
        wrong_result.result = "Unavailable".into();
        assert!(!filter.matches(&wrong_result));
        let mut wrong_kind = matching;
        wrong_kind.kind = "DNS".into();
        assert!(!filter.matches(&wrong_kind));
    }

    #[test]
    fn trace_requires_known_owner_and_both_endpoints_in_the_time_window() {
        assert!(valid_endpoint("[fe80::1%en0]:443"));
        assert!(!valid_endpoint("[fe80::1%bad scope]:443"));
        let selected = network(500_000, 18422, "firefox", 52206);
        let same = network(499_000, 18422, "firefox", 52206);
        let different_local = network(498_000, 18422, "firefox", 52207);
        let different_app = network(498_000, 18422, "other", 52206);
        let distant = network(199_999, 18422, "firefox", 52206);
        let unknown_actor = network(499_000, 0, "Unknown", 52206);
        let mut etw = same.clone();
        etw.op = "TCP connect".into();
        assert!(tcp_endpoints(&unknown_actor).is_none());
        assert_eq!(
            related_events(
                &selected,
                tcp_endpoints(&selected).unwrap(),
                [
                    &selected,
                    &same,
                    &different_local,
                    &different_app,
                    &distant,
                    &unknown_actor,
                    &etw,
                ]
            ),
            vec![&same, &selected],
        );
    }
}
