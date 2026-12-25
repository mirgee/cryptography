use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Axis, Block, Borders, Cell, Chart, Dataset, GraphType, Paragraph, Row, Table, Wrap,
};
use ratatui::Frame;

use crate::analysis::{ConfidenceInterval, RunningStats};

use super::app::{App, ExactView, RunStatus, Tab};
use super::config::{CipherChoice, ExperimentForm, Field};
use super::{preview, security};

type ChartSeries = (Vec<(f64, f64)>, Vec<(f64, f64)>);

/// Draws the complete application into any ratatui terminal backend.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let title = format!(
        " Attack Games — Chapter 2 | {} | {} | {}/{} trials | seed: {} ",
        app.tab.label(),
        app.status.label(),
        app.stats.trials(),
        app.total_trials,
        app.active_seed
            .map(|seed| seed.to_string())
            .unwrap_or_else(|| "not started".to_owned())
    );
    let title_color = match app.status {
        RunStatus::Running => Color::Green,
        RunStatus::Paused => Color::Yellow,
        RunStatus::Failed => Color::Red,
        _ => Color::Cyan,
    };
    let header = Paragraph::new(title)
        .style(Style::default().fg(title_color))
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(header, outer[0]);

    match app.tab {
        Tab::Configuration => render_configuration_screen(frame, app, outer[1]),
        Tab::Experiment => render_experiment(frame, app, outer[1]),
        Tab::ExactAnalysis => render_exact(frame, app, outer[1]),
        Tab::Help => render_help(frame, outer[1]),
    }

    let footer_text = if app.form.editing {
        "Enter: commit | Esc: restore | type digits/hex | Backspace: delete"
    } else {
        "1 config | 2 run | 3 security | 4 help | Tab next | s start | p pause | c cancel | r repeat | x exact | q quit"
    };
    let footer = Paragraph::new(footer_text)
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, outer[2]);
}

fn render_configuration_screen(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(44), Constraint::Min(20)])
        .split(area);
    render_form(frame, &app.form, app.config_error.as_deref(), columns[0]);
    preview::render_preview(frame, columns[1], app.example.as_ref(), app.form.editing);
}

fn render_experiment(frame: &mut Frame<'_>, app: &App, area: Rect) {
    if app.active_seed.is_none() {
        frame.render_widget(
            Paragraph::new(
                "No experiment has started. Press 1 to configure components, then s to start.",
            )
            .block(
                Block::default()
                    .title(" EMPIRICAL experiment ")
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(44), Constraint::Min(20)])
        .split(area);
    let sidebar = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(5)])
        .split(columns[0]);
    render_run_summary(frame, app.run_form(), sidebar[0]);
    render_live_estimates(frame, app, sidebar[1]);

    let charts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(columns[1]);
    render_probability_chart(frame, app, charts[0]);
    render_advantage_chart(frame, app, charts[1]);
}

fn render_form(
    frame: &mut Frame<'_>,
    form: &ExperimentForm,
    config_error: Option<&str>,
    area: Rect,
) {
    let values = [
        (Field::Game, "Game", "Semantic bit guessing".to_owned()),
        (Field::Cipher, "Cipher", form.cipher.name().to_owned()),
        (
            Field::Adversary,
            "Adversary",
            form.adversary.name().to_owned(),
        ),
        (
            Field::MessageLength,
            "Message bytes",
            form.message_len.clone(),
        ),
        (Field::Message0, "m0 (hex)", form.m0.clone()),
        (Field::Message1, "m1 (hex)", form.m1.clone()),
        (Field::Trials, "Trials", form.trials.clone()),
        (
            Field::CipherParameter,
            form.cipher.parameter_label(),
            if form.parameter.is_empty() {
                "—".to_owned()
            } else {
                form.parameter.clone()
            },
        ),
        (
            Field::Seed,
            "Seed (blank = random)",
            if form.seed.is_empty() {
                "<random>".to_owned()
            } else {
                form.seed.clone()
            },
        ),
    ];
    let mut lines = values
        .into_iter()
        .map(|(field, label, value)| {
            let selected = form.selected == field;
            let prefix = if selected { "> " } else { "  " };
            let style = if selected && form.editing {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else if selected {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::from(Span::styled(format!("{prefix}{label}: {value}"), style))
        })
        .collect::<Vec<_>>();
    lines.push(Line::from("↑/↓ select  ←/→ change  Enter edit  s start"));
    match form.cipher {
        CipherChoice::RepeatingXor => {
            lines.push(Line::from("Use message bytes > key bytes to expose reuse."));
        }
        CipherChoice::BiasedOneTimePad => {
            lines.push(Line::from("Bias 0.5 is uniform; 0 or 1 is deterministic."));
        }
        CipherChoice::LeakedBitOtp => {
            lines.push(Line::from(
                "m0/m1 must differ at the leaked bit for its attack.",
            ));
        }
        CipherChoice::Identity | CipherChoice::OneTimePad => {}
    }
    if let Some(error) = config_error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Invalid: {error}"),
            Style::default().fg(Color::Red),
        )));
        lines.push(Line::from(Span::styled(
            "Start disabled until the configuration is fixed.",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" Configuration ")
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_run_summary(frame: &mut Frame<'_>, form: &ExperimentForm, area: Rect) {
    let parameter = if form.parameter.is_empty() {
        "—"
    } else {
        form.parameter.as_str()
    };
    let lines = vec![
        Line::from(format!("Cipher: {}", form.cipher.name())),
        Line::from(format!("Adversary: {}", form.adversary.name())),
        Line::from(format!("Message bytes: {}", form.message_len)),
        Line::from(format!("{}: {}", form.cipher.parameter_label(), parameter)),
        Line::from(format!("m0: {}", form.m0)),
        Line::from(format!("m1: {}", form.m1)),
        Line::from(format!("Trials: {}", form.trials)),
        Line::from(""),
        Line::from("Press 1 to edit after completion/cancellation."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" Run configuration ")
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_live_estimates(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let probability = app.stats.winning_probability();
    let advantage = app.stats.advantage();
    let probability_ci = app.stats.probability_confidence_interval();
    let advantage_ci = app.stats.advantage_confidence_interval();
    let mut stats = vec![
        Line::from(format!("Completed: {}", app.stats.trials())),
        Line::from(format!("Wins: {}", app.stats.wins())),
        Line::from(format!(
            "Win probability: {}",
            probability.map_or_else(|| "—".to_owned(), |value| format!("{value:.6}"))
        )),
        Line::from(format!(
            "95% Wilson CI: {}",
            probability_ci.map_or_else(|| "—".to_owned(), format_interval)
        )),
        Line::from(format!(
            "Advantage |p-1/2|: {}",
            advantage.map_or_else(|| "—".to_owned(), |value| format!("{value:.6}"))
        )),
        Line::from(format!(
            "Advantage CI: {}",
            advantage_ci.map_or_else(|| "—".to_owned(), format_interval)
        )),
        Line::from(format!(
            "Optimal reference (TV/2): {}",
            app.theoretical_advantage
                .map_or_else(|| "unavailable".to_owned(), |value| format!("{value:.6}"))
        )),
        Line::from(""),
        Line::from("EMPIRICAL estimates are not security proofs."),
    ];
    if let Some(error) = &app.last_error {
        stats.push(Line::from(Span::styled(
            format!("Status: {error}"),
            Style::default().fg(Color::Red),
        )));
    }
    frame.render_widget(
        Paragraph::new(stats)
            .block(
                Block::default()
                    .title(" Live estimates ")
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn format_interval(interval: ConfidenceInterval) -> String {
    format!("[{:.6}, {:.6}]", interval.low, interval.high)
}

fn render_probability_chart(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let estimates = app
        .history
        .iter()
        .filter_map(|stats| {
            stats
                .winning_probability()
                .map(|value| (stats.trials() as f64, value))
        })
        .collect::<Vec<_>>();
    let (lower, upper) = confidence_series(app.history.as_slice(), false);
    let theoretical = app
        .theoretical_advantage
        .map(|advantage| {
            vec![
                (0.0, 0.5 + advantage),
                (app.total_trials as f64, 0.5 + advantage),
            ]
        })
        .unwrap_or_default();
    let mut datasets = vec![
        Dataset::default()
            .name("win probability")
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::Cyan))
            .data(&estimates),
        Dataset::default()
            .name("Wilson low/high")
            .marker(Marker::Dot)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::DarkGray))
            .data(&lower),
        Dataset::default()
            .name("Wilson high")
            .marker(Marker::Dot)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::DarkGray))
            .data(&upper),
    ];
    if app.theoretical_advantage.is_some() {
        datasets.push(
            Dataset::default()
                .name("optimal win = 1/2 + TV/2")
                .marker(Marker::Dot)
                .graph_type(GraphType::Line)
                .style(Style::default().fg(Color::Green))
                .data(&theoretical),
        );
    }
    render_chart(
        frame,
        area,
        " EMPIRICAL winning probability + 95% CI ",
        datasets,
        app.total_trials,
        1.0,
        &["0", "0.5", "1"],
    );
}

fn render_advantage_chart(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let estimates = app
        .history
        .iter()
        .filter_map(|stats| {
            stats
                .advantage()
                .map(|value| (stats.trials() as f64, value))
        })
        .collect::<Vec<_>>();
    let (lower, upper) = confidence_series(app.history.as_slice(), true);
    let theoretical = app
        .theoretical_advantage
        .map(|advantage| vec![(0.0, advantage), (app.total_trials as f64, advantage)])
        .unwrap_or_default();
    let mut datasets = vec![
        Dataset::default()
            .name("advantage |p-1/2|")
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::Magenta))
            .data(&estimates),
        Dataset::default()
            .name("transformed CI low")
            .marker(Marker::Dot)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::DarkGray))
            .data(&lower),
        Dataset::default()
            .name("transformed CI high")
            .marker(Marker::Dot)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(Color::DarkGray))
            .data(&upper),
    ];
    if app.theoretical_advantage.is_some() {
        datasets.push(
            Dataset::default()
                .name("optimal TV/2")
                .marker(Marker::Dot)
                .graph_type(GraphType::Line)
                .style(Style::default().fg(Color::Green))
                .data(&theoretical),
        );
    }
    render_chart(
        frame,
        area,
        " EMPIRICAL bit-guessing advantage + 95% CI ",
        datasets,
        app.total_trials,
        0.5,
        &["0", "0.25", "0.5"],
    );
}

fn confidence_series(stats: &[RunningStats], advantage: bool) -> ChartSeries {
    let mut lower = Vec::new();
    let mut upper = Vec::new();
    for stat in stats {
        let interval = if advantage {
            stat.advantage_confidence_interval()
        } else {
            stat.probability_confidence_interval()
        };
        if let Some(interval) = interval {
            lower.push((stat.trials() as f64, interval.low));
            upper.push((stat.trials() as f64, interval.high));
        }
    }
    (lower, upper)
}

fn render_chart(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    datasets: Vec<Dataset<'_>>,
    total_trials: u64,
    y_max: f64,
    y_labels: &[&str],
) {
    let chart = Chart::new(datasets)
        .block(Block::default().title(title).borders(Borders::ALL))
        .x_axis(
            Axis::default()
                .title("completed trials")
                .style(Style::default().fg(Color::Gray))
                .bounds([0.0, total_trials as f64])
                .labels(vec!["0".to_owned(), total_trials.to_string()]),
        )
        .y_axis(
            Axis::default()
                .style(Style::default().fg(Color::Gray))
                .bounds([0.0, y_max])
                .labels(y_labels.iter().map(|label| (*label).to_owned())),
        );
    frame.render_widget(chart, area);
}

fn render_exact(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let Some(exact) = &app.exact else {
        let message = app.last_error.as_deref().unwrap_or(
            "Press x to enumerate exact distributions. Large spaces are rejected, not sampled.",
        );
        frame.render_widget(
            Paragraph::new(message)
                .block(
                    Block::default()
                        .title(" EXACT / EXHAUSTIVE analysis ")
                        .borders(Borders::ALL),
                )
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(5)])
        .split(area);
    security::render_security_table(frame, exact, sections[0]);
    let tables = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(sections[1]);
    render_heatmap(frame, app, exact, tables[0]);
    render_distribution_comparison(frame, app, exact, tables[1]);
}

fn render_heatmap(frame: &mut Frame<'_>, app: &App, exact: &ExactView, area: Rect) {
    let ciphertexts = app.visible_ciphertexts();
    let offset = app
        .distribution_offset
        .min(ciphertexts.len().saturating_sub(1));
    let visible_columns = (area.width.saturating_sub(14) as usize / 10).max(1);
    let visible = ciphertexts
        .iter()
        .skip(offset)
        .take(visible_columns)
        .collect::<Vec<_>>();
    let witness = exact.analysis.counterexample.as_ref();
    let mut header_cells = vec![Cell::from("m \\ c")];
    header_cells.extend(visible.iter().map(|ciphertext| {
        let short = short_label(&ciphertext.label(), 8);
        let style = if witness.is_some_and(|example| &example.ciphertext == *ciphertext) {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Cell::from(short).style(style)
    }));
    let max_probability = exact
        .analysis
        .distribution0
        .probabilities()
        .values()
        .chain(exact.analysis.distribution1.probabilities().values())
        .copied()
        .fold(0.0f64, f64::max)
        .max(f64::MIN_POSITIVE);
    let rows = [
        ("m0", &exact.analysis.distribution0),
        ("m1", &exact.analysis.distribution1),
    ]
    .into_iter()
    .map(|(label, distribution)| {
        let mut cells = vec![Cell::from(label)];
        cells.extend(visible.iter().map(|ciphertext| {
            let probability = distribution.probability(ciphertext);
            let intensity = (probability / max_probability).clamp(0.0, 1.0);
            let green = (20.0 + 180.0 * intensity) as u8;
            let blue = (50.0 + 205.0 * intensity) as u8;
            Cell::from(format!("{probability:.4}")).style(
                Style::default()
                    .bg(Color::Rgb(0, green, blue))
                    .fg(if intensity > 0.55 {
                        Color::Black
                    } else {
                        Color::White
                    }),
            )
        }));
        Row::new(cells)
    })
    .collect::<Vec<_>>();
    let mut widths = vec![Constraint::Length(10)];
    widths.extend(std::iter::repeat_n(Constraint::Length(10), visible.len()));
    let title = format!(
        " Conditional P[c|m] heatmap [{}/{}] ←/→ ",
        offset.saturating_add(1),
        ciphertexts.len()
    );
    frame.render_widget(
        Table::new(rows, widths)
            .header(Row::new(header_cells).style(Style::default().fg(Color::Yellow)))
            .block(Block::default().title(title).borders(Borders::ALL))
            .column_spacing(0),
        area,
    );
}

fn render_distribution_comparison(frame: &mut Frame<'_>, app: &App, exact: &ExactView, area: Rect) {
    let ciphertexts = app.visible_ciphertexts();
    let offset = app
        .distribution_offset
        .min(ciphertexts.len().saturating_sub(1));
    let row_limit = area.height.saturating_sub(4) as usize;
    let witness = exact.analysis.counterexample.as_ref();
    let rows = ciphertexts
        .iter()
        .skip(offset)
        .take(row_limit)
        .map(|ciphertext| {
            let p0 = exact.analysis.distribution0.probability(ciphertext);
            let p1 = exact.analysis.distribution1.probability(ciphertext);
            let difference = (p0 - p1).abs();
            let style = if witness.is_some_and(|example| &example.ciphertext == ciphertext) {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new(vec![
                short_label(&ciphertext.label(), 12),
                format!("{p0:.8}"),
                format!("{p1:.8}"),
                format!("{difference:.8}"),
            ])
            .style(style)
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(13),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Min(12),
            ],
        )
        .header(
            Row::new(vec!["c", "P[c|m0]", "P[c|m1]", "|difference|"])
                .style(Style::default().fg(Color::Yellow)),
        )
        .block(
            Block::default()
                .title(format!(
                    " Side-by-side distributions [{}/{}] ",
                    offset.saturating_add(1),
                    ciphertexts.len()
                ))
                .borders(Borders::ALL),
        ),
        area,
    );
}

fn short_label(label: &str, max_chars: usize) -> String {
    if label.chars().count() <= max_chars {
        label.to_owned()
    } else {
        label
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect::<String>()
            + "…"
    }
}

fn render_help(frame: &mut Frame<'_>, area: Rect) {
    let text = vec![
        Line::from("SEMANTIC SECURITY — Attack Game 2.1"),
        Line::from("1. The adversary supplies distinct equal-length m0 and m1."),
        Line::from("2. The challenger samples a fresh secret bit b and key K."),
        Line::from("3. The adversary sees only E(K, m_b), m0, and m1, then guesses b."),
        Line::from("4. Trials use fresh keys and fresh per-trial adversary state."),
        Line::from(""),
        Line::from("Empirical advantage = |estimated Pr[win] - 1/2|."),
        Line::from("Gray chart lines are 95% Wilson confidence bounds, not proofs."),
        Line::from(""),
        Line::from("CONFIGURATION EXAMPLE"),
        Line::from("The preview fixes b=0 and uses fixed seeds with your selected messages."),
        Line::from("It illustrates the components and never contributes to experiment statistics."),
        Line::from(""),
        Line::from("SECURITY TABLE AND EXACT ANALYSIS"),
        Line::from("P[c|m] = sum_k Pr[K=k] * 1[E(k,m)=c]."),
        Line::from("TV(P0,P1) = 1/2 * sum_c |P0(c)-P1(c)|."),
        Line::from("Optimal Pr[win] = (1+TV)/2; advantage = TV/2."),
        Line::from("Perfect secrecy requires identical distributions for every message pair."),
        Line::from("All-pair and selected-pair semantic results are deliberately separate."),
        Line::from("Message/key recovery are marked NOT MODELED until their analyses exist."),
        Line::from("Cycling the adversary visits only choices compatible with the cipher."),
        Line::from("An invalid configuration shows its reason and cannot be started."),
        Line::from(""),
        Line::from("KEYS"),
        Line::from("1 configuration | 2 experiment | 3 security | 4 help | Tab next"),
        Line::from("↑/↓ fields | ←/→ choices or ciphertext scroll"),
        Line::from("Enter edit | s start | p pause/resume | c cancel | r same-seed repeat"),
        Line::from("x recompute exact analysis | q quit"),
        Line::from(""),
        Line::from("Educational synthetic ciphers only — not production cryptography."),
    ];
    frame.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .title(" Help and mathematics ")
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: true }),
        area,
    );
}

#[cfg(test)]
mod tests {
    use ratatui::{backend::TestBackend, Terminal};

    use super::draw;
    use crate::analysis::RunningStats;
    use crate::tui::app::{App, Tab};

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn empirical_view_displays_actual_stats_and_intervals() {
        let mut app = App::new();
        app.tab = Tab::Experiment;
        app.active_seed = Some(1);
        app.total_trials = 10;
        app.theoretical_advantage = Some(0.25);
        let mut stats = RunningStats::default();
        for _ in 0..7 {
            stats.record(true);
        }
        for _ in 0..3 {
            stats.record(false);
        }
        app.stats = stats;
        app.history.push(stats);
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Win probability: 0.700000"));
        assert!(text.contains("Advantage |p-1/2|: 0.200000"));
        assert!(text.contains("Optimal reference (TV/2): 0.250000"));
        assert!(text.contains("95% Wilson CI"));
        assert!(text.contains("EMPIRICAL"));
    }

    #[test]
    fn exact_view_displays_the_same_distribution_probabilities_as_analysis() {
        let mut app = App::new();
        app.form.seed = "1".to_owned();
        app.refresh_exact();
        app.tab = Tab::ExactAnalysis;
        let backend = TestBackend::new(140, 42);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("TV = 0.00000000"));
        assert!(text.contains("0 ADVANTAGE · pair"));
        assert!(text.contains("0.00390625"));
        assert!(text.contains("Perfect secrecy"));
        assert!(text.contains("PASS · exhaustive"));
        assert!(text.contains("All 256 message-conditioned distributions"));
        assert!(text.contains("Message recovery"));
        assert!(text.contains("NOT MODELED"));
        assert!(text.contains("SECURITY — exact/exhaustive"));
    }

    #[test]
    fn security_table_separates_full_space_failure_from_selected_pair_security() {
        let mut app = App::new();
        app.form.cipher = crate::tui::CipherChoice::LeakedBitOtp;
        app.form.parameter = "0".to_owned();
        app.form.m0 = "00".to_owned();
        app.form.m1 = "02".to_owned();
        app.refresh_exact();
        app.tab = Tab::ExactAnalysis;
        let backend = TestBackend::new(160, 42);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("FAIL · counterexample"));
        assert!(text.contains("FAIL · all pairs"));
        assert!(text.contains("0 ADVANTAGE · pair"));
        assert!(text.contains("TV = 0.00000000"));
    }

    #[test]
    fn configuration_view_displays_deterministic_example() {
        let app = App::new();
        let backend = TestBackend::new(140, 42);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("CIPHER & ADVERSARY EXAMPLE"));
        assert!(text.contains("Fixed example bit b = 0"));
        assert!(text.contains("m0 = 00"));
        assert!(text.contains("m1 = 01"));
        assert!(text.contains("Fixed-seed illustration only"));
    }

    #[test]
    fn large_cipher_preview_remains_visible_and_errors_are_not_duplicated() {
        let mut app = App::new();
        app.form.adversary = crate::tui::AdversaryChoice::Optimal;
        app.form.message_len = "4".to_owned();
        app.form.m0 = "00000000".to_owned();
        app.form.m1 = "00000001".to_owned();
        app.refresh_preview();
        app.refresh_config_status();
        let backend = TestBackend::new(160, 42);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("c  = m0 XOR k ="));
        assert!(text.contains("No example guess from the selected adversary"));
        assert!(text.contains("Invalid:"));
        assert!(text.contains("Start disabled"));
        assert_eq!(text.matches("enumeration limit exceeded").count(), 1);

        app.start_current();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert_eq!(text.matches("enumeration limit exceeded").count(), 1);
        assert!(app.last_error.is_none());
        assert_eq!(app.status, crate::tui::RunStatus::Idle);
        assert_eq!(app.tab, crate::tui::Tab::Configuration);
    }

    #[test]
    fn small_terminal_render_does_not_panic() {
        let app = App::new();
        let backend = TestBackend::new(20, 8);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
    }
}
