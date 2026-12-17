use super::{BORDER, DIM, PANEL, RED, SUB, heading, panel, primary};
use crate::{
    Processes, native,
    ownership::{self, Query, Report},
};
use eframe::egui::*;
use std::{path::PathBuf, sync::mpsc, thread};

#[derive(Default, PartialEq)]
enum Target {
    #[default]
    TcpPort,
    File,
}

#[derive(Default)]
pub(super) struct Lookup {
    target: Target,
    port: String,
    path: String,
    picked_path: Option<PathBuf>,
    pending: Option<mpsc::Receiver<Result<Report, String>>>,
    result: Option<Result<Report, String>>,
}

impl Lookup {
    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        hwnd: isize,
        processes: &Processes,
        replay: bool,
    ) -> Option<u32> {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(result) => self.result = Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.result = Some(Err("The lookup stopped before returning a result.".into()));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            if self.result.is_some() {
                self.pending = None;
            }
        }
        ui.label(heading("Find owner", 33.));
        ui.label(RichText::new("Look up a listening TCP port or a file in use.").color(SUB));
        ui.add_space(16.);
        panel(PANEL, 16, 14)
            .stroke(Stroke::new(1_f32, BORDER))
            .corner_radius(8.)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                self.form(ui, hwnd);
            });
        ui.add_space(18.);
        self.results(ui, processes, replay)
    }

    fn form(&mut self, ui: &mut Ui, hwnd: isize) {
        ui.add_enabled_ui(self.pending.is_none(), |ui| {
            ui.horizontal(|ui| {
                let port = ui.selectable_value(&mut self.target, Target::TcpPort, "TCP listener");
                let file = ui.selectable_value(&mut self.target, Target::File, "File in use");
                if port.changed() || file.changed() {
                    self.result = None;
                }
            });
            ui.add_space(7.);
            ui.label(match self.target {
                Target::TcpPort => "Local TCP port",
                Target::File => "File path",
            });
            let (input, find) = ui
                .horizontal(|ui| {
                    let input = match self.target {
                        Target::TcpPort => ui.add_sized(
                            [155., 34.],
                            TextEdit::singleline(&mut self.port)
                                .vertical_align(Align::Center)
                                .hint_text("1–65535"),
                        ),
                        Target::File => {
                            let input = ui.add_sized(
                                [(ui.available_width() - 172.).clamp(180., 550.), 34.],
                                TextEdit::singleline(&mut self.path)
                                    .vertical_align(Align::Center)
                                    .hint_text("Enter a path or browse"),
                            );
                            if input.changed() {
                                self.picked_path = None;
                            }
                            if ui.add_sized([86., 34.], Button::new("Browse…")).clicked()
                                && let Some(path) = native::choose_file(
                                    hwnd,
                                    std::path::Path::new(""),
                                    "All files\0*.*\0\0",
                                )
                            {
                                self.path = path.to_string_lossy().into_owned();
                                self.picked_path = Some(path);
                                self.result = None;
                            }
                            input
                        }
                    };
                    (input, ui.add(primary("Find")).clicked())
                })
                .inner;
            if input.changed() {
                self.result = None;
            }
            if find || (input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))) {
                self.start(ui.ctx().clone());
            }
        });
    }

    fn results(&self, ui: &mut Ui, processes: &Processes, replay: bool) -> Option<u32> {
        if self.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Looking up owners…");
            });
            return None;
        }
        let report = match &self.result {
            None => return None,
            Some(Err(error)) => {
                ui.label(RichText::new(error).color(RED));
                return None;
            }
            Some(Ok(report)) => report,
        };
        if report.owners.is_empty() {
            ui.label(heading(
                match self.target {
                    Target::TcpPort => "No TCP listeners found",
                    Target::File => "No visible processes found",
                },
                17.,
            ));
            ui.label(RichText::new(&report.scope).color(DIM));
            return None;
        }

        ui.label(heading(
            match self.target {
                Target::TcpPort => "TCP listeners".into(),
                Target::File => format!("Processes using this file ({})", report.owners.len()),
            },
            19.,
        ));
        ui.label(RichText::new(&report.scope).color(DIM));
        ui.add_space(8.);

        let listener = self.target == Target::TcpPort;
        let name_width = if listener { 220. } else { 350. };
        ui.horizontal(|ui| {
            column(ui, name_width, "Process", false);
            column(ui, 95., "PID", false);
            if listener {
                column(ui, 220., "Local address", false);
            }
        });
        ui.separator();
        let mut selected = None;
        ui.spacing_mut().item_spacing.y = 0.;
        ScrollArea::vertical().show_rows(ui, 37., report.owners.len(), |ui, range| {
            for owner in &report.owners[range] {
                ui.horizontal(|ui| {
                    column(ui, name_width, &owner.name, true);
                    let pid = if owner.pid == 0 {
                        "Unavailable".into()
                    } else {
                        owner.pid.to_string()
                    };
                    column(ui, 95., &pid, true);
                    if listener {
                        column(ui, 220., &owner.endpoint, true);
                    }
                    if !replay
                        && processes.contains_key(&owner.pid)
                        && ui.button("View activity").clicked()
                    {
                        selected = Some(owner.pid);
                    }
                });
                ui.add_space(5.);
            }
        });
        selected
    }

    fn start(&mut self, ctx: Context) {
        let query = match self.target {
            Target::TcpPort => self
                .port
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&port| port != 0)
                .map(Query::TcpPort)
                .ok_or("Enter a TCP port from 1 to 65535."),
            Target::File if self.path.is_empty() => Err("Enter a file path or choose Browse."),
            Target::File => Ok(Query::File(
                self.picked_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(&self.path)),
            )),
        };
        let query = match query {
            Ok(query) => query,
            Err(error) => {
                self.result = Some(Err(error.into()));
                return;
            }
        };
        self.result = None;
        let (tx, rx) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("owner-lookup".into())
            .spawn(move || {
                let _ = tx.send(ownership::find(query));
                ctx.request_repaint();
            }) {
            Ok(_) => self.pending = Some(rx),
            Err(error) => self.result = Some(Err(format!("Could not start lookup: {error}"))),
        }
    }
}

fn column(ui: &mut Ui, width: f32, text: &str, value: bool) {
    let style = if value {
        RichText::new(text)
    } else {
        RichText::new(text).color(DIM).strong()
    };
    ui.allocate_ui_with_layout(
        vec2(width, 32.),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, 32.));
            ui.add(Label::new(style).truncate().selectable(value))
                .on_hover_text(text);
        },
    );
}
