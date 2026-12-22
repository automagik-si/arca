//! How well an app matches what was typed. Higher is better; None is no match. Case is ignored.

use crate::catalog::App;

/// The score of `query` against one text: the whole text, a prefix, a word's prefix, a substring, then the letters in
/// order.
fn score_text(query: &str, text: &str) -> Option<u32> {
    let text = text.to_lowercase();
    if text == query {
        return Some(1000);
    }
    if text.starts_with(query) {
        return Some(800);
    }
    if text
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| !word.is_empty() && word.starts_with(query))
    {
        return Some(600);
    }
    if text.contains(query) {
        return Some(400);
    }
    let mut letters = text.chars();
    if query.chars().all(|q| letters.any(|t| t == q)) {
        return Some(100);
    }
    None
}

/// The score of `query` against an app's title, its template and its identity. An empty query matches every app.
pub fn score(query: &str, app: &App) -> Option<u32> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return Some(0);
    }
    [
        score_text(&query, &app.title),
        score_text(&query, &app.template).map(|s| s.saturating_sub(50)),
        score_text(&query, &app.id.0).map(|s| s.saturating_sub(100)),
    ]
    .into_iter()
    .flatten()
    .max()
}
