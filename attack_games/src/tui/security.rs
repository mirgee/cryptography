use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::{Block, Borders, Cell, Row, Table};
use ratatui::Frame;

use crate::analysis::PROBABILITY_EPSILON;

use super::app::{ExactPair, ExactView, SecurityView};
use super::config::encode_hex;

struct SecurityRow {
    notion: String,
    result: String,
    evidence: String,
    color: Color,
}

/// Formats a probability for terminal tables, switching to scientific
/// notation for the very small values analytic models produce.
pub(crate) fn format_probability(probability: f64) -> String {
    if probability == 0.0 {
        "0".to_owned()
    } else if probability < 1e-4 {
        format!("{probability:.4e}")
    } else {
        format!("{probability:.8}")
    }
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
        .block(Block::default().title(" SECURITY ").borders(Borders::ALL)),
        area,
    );
}

fn security_rows(exact: &ExactView) -> Vec<SecurityRow> {
    let (perfect_result, perfect_evidence, perfect_color) = match &exact.security {
        SecurityView::Perfect { messages } => (
            "PASS".to_owned(),
            format!("All {messages} message-conditioned distributions are identical"),
            Color::LightGreen,
        ),
        SecurityView::ProvenPerfect { reason } => (
            "PASS · proven".to_owned(),
            reason.clone(),
            Color::LightGreen,
        ),
        SecurityView::NotPerfect { counterexample, .. } => (
            "FAIL".to_owned(),
            format_counterexample(counterexample),
            Color::Red,
        ),
        SecurityView::ProvenInsecure {
            counterexample,
            reason,
        } => (
            "FAIL · witness".to_owned(),
            format!(
                "{reason}; witness {}",
                format_counterexample(counterexample)
            ),
            Color::Red,
        ),
        SecurityView::Unavailable(error) => (
            "UNKNOWN · full space".to_owned(),
            error.clone(),
            Color::Yellow,
        ),
    };
    let (semantic_result, semantic_evidence, semantic_color) = match &exact.security {
        SecurityView::Perfect { .. } | SecurityView::ProvenPerfect { .. } => (
            "PASS".to_owned(),
            "Zero optimal advantage; equivalent to perfect security here".to_owned(),
            Color::LightGreen,
        ),
        SecurityView::NotPerfect { .. } | SecurityView::ProvenInsecure { .. } => (
            "FAIL".to_owned(),
            "The perfect-security witness is a distinguishing message pair".to_owned(),
            Color::Red,
        ),
        SecurityView::Unavailable(_) => (
            "UNKNOWN".to_owned(),
            "Requires a full-space result, not just the selected pair".to_owned(),
            Color::Yellow,
        ),
    };

    let (pair_indistinguishable, pair_evidence) = match &exact.analysis {
        ExactPair::Enumerated(analysis) => (
            analysis.total_variation <= PROBABILITY_EPSILON,
            format!(
                "m0={} m1={}: TV = {:.8}; optimal win = {:.8}",
                short(&encode_hex(&exact.pair.m0)),
                short(&encode_hex(&exact.pair.m1)),
                analysis.total_variation,
                analysis.optimal_success
            ),
        ),
        ExactPair::Analytic { report, .. } => (
            report.total_variation <= PROBABILITY_EPSILON,
            format!(
                "m0={} m1={}: TV = {:.8}; optimal win = {:.8}",
                short(&encode_hex(&exact.pair.m0)),
                short(&encode_hex(&exact.pair.m1)),
                report.total_variation,
                report.optimal_success
            ),
        ),
    };
    let pair_result = if pair_indistinguishable {
        "0 ADVANTAGE".to_owned()
    } else {
        format!(
            "ADV = {:.6}",
            match &exact.analysis {
                ExactPair::Enumerated(analysis) => analysis.optimal_advantage,
                ExactPair::Analytic { report, .. } => report.optimal_advantage,
            }
        )
    };

    vec![
        SecurityRow {
            notion: "Perfect security".to_owned(),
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

fn format_counterexample(counterexample: &crate::analysis::SecurityCounterexample) -> String {
    format!(
        "m={}/{} c={}: P0={}, P1={}",
        short(&encode_hex(&counterexample.m0)),
        short(&encode_hex(&counterexample.m1)),
        short(&counterexample.ciphertext.label()),
        format_probability(counterexample.p0),
        format_probability(counterexample.p1)
    )
}

fn short(value: &str) -> String {
    const MAX_CHARS: usize = 12;
    if value.chars().count() <= MAX_CHARS {
        value.to_owned()
    } else {
        value.chars().take(MAX_CHARS - 1).collect::<String>() + "…"
    }
}
