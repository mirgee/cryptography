use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::{Block, Borders, Cell, Row, Table};
use ratatui::Frame;

use crate::analysis::PROBABILITY_EPSILON;

use super::app::{ExactView, SecrecyView};
use super::config::encode_hex;

struct SecurityRow {
    notion: String,
    result: String,
    evidence: String,
    color: Color,
}

/// Renders security claims without mixing exact analysis and empirical runs.
pub fn render_security_table(frame: &mut Frame<'_>, exact: &ExactView, area: Rect) {
    let rows = security_rows(exact).into_iter().map(|row| {
        Row::new(vec![
            Cell::from(row.notion),
            Cell::from(row.result).style(Style::default().fg(row.color)),
            Cell::from(row.evidence),
        ])
    });
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(34),
                Constraint::Length(25),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(vec!["Notion", "Result", "Evidence"])
                .style(Style::default().fg(Color::Yellow)),
        )
        .block(
            Block::default()
                .title(" SECURITY — exhaustive ")
                .borders(Borders::ALL),
        ),
        area,
    );
}

fn security_rows(exact: &ExactView) -> Vec<SecurityRow> {
    let (perfect_result, perfect_evidence, perfect_color) = match &exact.secrecy {
        SecrecyView::Perfect { messages } => (
            "PASS · exhaustive".to_owned(),
            format!("All {messages} message-conditioned distributions are identical"),
            Color::LightGreen,
        ),
        SecrecyView::NotPerfect { counterexample, .. } => (
            "FAIL · counterexample".to_owned(),
            format!(
                "m={}/{} c={}: P0={:.6}, P1={:.6}",
                short(&encode_hex(&counterexample.m0)),
                short(&encode_hex(&counterexample.m1)),
                short(&counterexample.ciphertext.label()),
                counterexample.p0,
                counterexample.p1
            ),
            Color::Red,
        ),
        SecrecyView::Unavailable(error) => (
            "UNKNOWN · full space".to_owned(),
            error.clone(),
            Color::Yellow,
        ),
    };
    let (semantic_result, semantic_evidence, semantic_color) = match &exact.secrecy {
        SecrecyView::Perfect { .. } => (
            "PASS · all pairs".to_owned(),
            "Zero optimal advantage; equivalent to perfect secrecy here".to_owned(),
            Color::LightGreen,
        ),
        SecrecyView::NotPerfect { .. } => (
            "FAIL · all pairs".to_owned(),
            "The perfect-secrecy witness is a distinguishing message pair".to_owned(),
            Color::Red,
        ),
        SecrecyView::Unavailable(_) => (
            "UNKNOWN · all pairs".to_owned(),
            "Requires a full-space result, not just the selected pair".to_owned(),
            Color::Yellow,
        ),
    };

    let analysis = &exact.analysis;
    let pair_indistinguishable = analysis.total_variation <= PROBABILITY_EPSILON;
    let pair_result = if pair_indistinguishable {
        "0 ADVANTAGE · pair".to_owned()
    } else {
        format!("ADV = {:.6} · pair", analysis.optimal_advantage)
    };
    let pair_evidence = format!(
        "m0={} m1={}: TV = {:.8}; optimal win = {:.8}",
        short(&encode_hex(&exact.pair.m0)),
        short(&encode_hex(&exact.pair.m1)),
        analysis.total_variation,
        analysis.optimal_success
    );

    vec![
        SecurityRow {
            notion: "Perfect secrecy".to_owned(),
            result: perfect_result,
            evidence: perfect_evidence,
            color: perfect_color,
        },
        SecurityRow {
            notion: "Semantic security, all pairs".to_owned(),
            result: semantic_result,
            evidence: semantic_evidence,
            color: semantic_color,
        },
        SecurityRow {
            notion: "Semantic security, selected pair".to_owned(),
            result: pair_result,
            evidence: pair_evidence,
            color: if pair_indistinguishable {
                Color::LightGreen
            } else {
                Color::Red
            },
        },
        SecurityRow {
            notion: "Message recovery".to_owned(),
            result: "NOT MODELED".to_owned(),
            evidence: "Recovery game and exact analysis are not implemented".to_owned(),
            color: Color::DarkGray,
        },
        SecurityRow {
            notion: "Key recovery".to_owned(),
            result: "NOT MODELED".to_owned(),
            evidence: "Recovery game and exact analysis are not implemented".to_owned(),
            color: Color::DarkGray,
        },
    ]
}

fn short(value: &str) -> String {
    const MAX_CHARS: usize = 12;
    if value.chars().count() <= MAX_CHARS {
        value.to_owned()
    } else {
        value.chars().take(MAX_CHARS - 1).collect::<String>() + "…"
    }
}
