"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/hokoku.py

報告 HOKOKU - "Report"

The Export Engine. HOKOKU turns a password vault's aggregate history
and statistics into two downloadable report formats:

    generate_pdf_report(entries, statistics)  -> str (filepath)
        A styled, multi-page, cyberpunk-themed PDF built with
        ReportLab: cover page, summary/strength meter/risk score,
        general security recommendations, and a paginated password
        history table.

    generate_json_report(entries, statistics) -> str (filepath)
        A structured JSON export of the same underlying data.

Both functions match app.py's existing /report route exactly:
    file_path = hokoku.generate_pdf_report(entries, statistics)
    file_path = hokoku.generate_json_report(entries, statistics)
    return send_file(file_path, as_attachment=True)

Design note on Japanese glyph rendering:
    ReportLab's built-in Base-14 fonts (Helvetica, etc.) contain no
    CJK glyphs, and ReportLab's built-in CID fonts (e.g. HeiseiMin-W3)
    do not embed actual glyph outlines - they only work if the PDF
    viewer's own system happens to have a compatible Japanese font
    installed, which is not guaranteed. To render the kanji/Japanese
    accents requested for this report reliably in ANY PDF viewer, this
    module attempts to locate and EMBED a real TrueType Japanese font
    already present on the system (several common Linux paths are
    checked). If no such font can be found, the report still renders
    correctly and completely - it simply falls back to clean,
    romanized branding text instead of raw kanji, rather than risking
    blank/broken glyph boxes.
"""

import os
import json
from datetime import datetime

from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

from modules import shinpan


# ------------------------------------------------------------------
# Output directory
# ------------------------------------------------------------------
# Reports are written to KAGAMI/exports/, matching the project's
# documented folder structure.
EXPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "exports"
)


# ------------------------------------------------------------------
# Cyberpunk color palette (RGB tuples, 0.0-1.0 range for ReportLab)
# ------------------------------------------------------------------
BG_COLOR = (0.02, 0.02, 0.06)        # near-black deep navy background
NEON_CYAN = (0.0, 0.85, 1.0)
NEON_PURPLE = (0.58, 0.25, 0.92)
NEON_MAGENTA = (1.0, 0.15, 0.6)
NEON_GREEN = (0.25, 1.0, 0.55)
NEON_ORANGE = (1.0, 0.55, 0.15)
NEON_RED = (1.0, 0.25, 0.35)
TEXT_LIGHT = (0.88, 0.92, 0.97)
TEXT_MUTED = (0.55, 0.60, 0.72)
GRID_LINE = (0.14, 0.16, 0.26)
ROW_STRIPE = (0.06, 0.06, 0.12)


# ------------------------------------------------------------------
# Japanese font registration (embedded TrueType, with graceful fallback)
# ------------------------------------------------------------------
def _register_japanese_font():
    """
    Attempts to locate and register a real, embeddable TrueType
    Japanese font from a list of common installation paths.

    Returns:
        str | None: The registered ReportLab font name to use for
                    Japanese text, or None if no suitable font could
                    be found (callers must fall back to romanized text
                    in that case).
    """
    candidate_paths = [
        "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf",
        "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf",
        "/usr/share/fonts/truetype/takao-gothic/TakaoPGothic.ttf",
        "/usr/share/fonts/truetype/vlgothic/VL-Gothic-Regular.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
        "C:\\Windows\\Fonts\\msgothic.ttc",
    ]

    for path in candidate_paths:
        if os.path.isfile(path):
            try:
                pdfmetrics.registerFont(TTFont("KagamiJapanese", path))
                return "KagamiJapanese"
            except Exception:
                # Font file present but unusable (unsupported format,
                # corrupt, etc.) - keep trying other candidates.
                continue

    return None


# Registered once at import time so every report generation reuses it.
JAPANESE_FONT_NAME = _register_japanese_font()


# ------------------------------------------------------------------
# Internal drawing helpers
# ------------------------------------------------------------------
def _score_color(score):
    """
    Maps a 0-100 score to a themed neon color for visual emphasis.

    Args:
        score (int | float): Score between 0 and 100.

    Returns:
        tuple: (r, g, b) color, matching modules.shinpan's bands.
    """
    if score <= 20:
        return NEON_RED
    elif score <= 40:
        return NEON_ORANGE
    elif score <= 60:
        return (1.0, 0.85, 0.2)  # neon yellow
    elif score <= 80:
        return NEON_CYAN
    else:
        return NEON_GREEN


def _draw_background(c, width, height):
    """
    Fills the full page with the dark cyberpunk background and draws
    subtle neon corner-bracket accents (HUD-style framing).

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        width (float): Page width in points.
        height (float): Page height in points.
    """
    c.setFillColorRGB(*BG_COLOR)
    c.rect(0, 0, width, height, fill=1, stroke=0)

    c.setStrokeColorRGB(*NEON_CYAN)
    c.setLineWidth(1)
    margin = 24
    corner = 26

    # Four corner brackets, evoking a HUD/targeting-reticle motif.
    c.line(margin, height - margin, margin + corner, height - margin)
    c.line(margin, height - margin, margin, height - margin - corner)

    c.line(width - margin, height - margin, width - margin - corner, height - margin)
    c.line(width - margin, height - margin, width - margin, height - margin - corner)

    c.line(margin, margin, margin + corner, margin)
    c.line(margin, margin, margin, margin + corner)

    c.line(width - margin, margin, width - margin - corner, margin)
    c.line(width - margin, margin, width - margin, margin + corner)


def _draw_footer(c, width, page_label, generated_at):
    """
    Draws the standard footer present on every content page: a neon
    divider line, KAGAMI branding, the current section label, and the
    report's generation timestamp.

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        width (float): Page width in points.
        page_label (str): Short label identifying the current section
                           (e.g. "Summary", "History 2/3").
        generated_at (str): Human-readable generation timestamp.
    """
    c.setStrokeColorRGB(*NEON_PURPLE)
    c.setLineWidth(0.75)
    c.line(50, 45, width - 50, 45)

    c.setFillColorRGB(*TEXT_MUTED)
    c.setFont("Helvetica", 8)
    c.drawString(50, 32, "KAGAMI - Reflect / Analyze / Protect")
    c.drawRightString(width - 50, 32, f"{page_label}  |  Generated {generated_at}")


def _draw_japanese_or_fallback(c, x, y, kanji_text, fallback_text, size, color):
    """
    Draws Japanese text using the embedded font if one was found at
    import time; otherwise draws a romanized fallback string in
    italic Helvetica so the layout still reads cleanly.

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        x (float): Center x-coordinate for the text.
        y (float): Baseline y-coordinate for the text.
        kanji_text (str): The Japanese text to draw if a font is available.
        fallback_text (str): Romanized text to draw otherwise.
        size (float): Font size for the Japanese text (fallback uses
                       a proportionally smaller size).
        color (tuple): (r, g, b) fill color.
    """
    c.setFillColorRGB(*color)
    if JAPANESE_FONT_NAME:
        c.setFont(JAPANESE_FONT_NAME, size)
        c.drawCentredString(x, y, kanji_text)
    else:
        c.setFont("Helvetica-Oblique", max(9, size * 0.35))
        c.drawCentredString(x, y, fallback_text)


def _draw_torii_gate(c, center_x, top_y, gate_width, color):
    """
    Draws KAGAMI's locked logo mark: a simple vector Torii gate, built
    entirely from ReportLab line primitives so it renders identically
    on every system regardless of font or glyph availability (unlike
    the kanji text drawn by _draw_japanese_or_fallback()).

    Proportions (kasagi lintel with upturned ends, a narrower nuki
    crossbar beneath it, and two pillars) are fixed here so the mark
    is identical everywhere it is drawn - this function's signature
    only ever changes position and overall size, never the shape.

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        center_x (float): Horizontal center of the mark.
        top_y (float): Y-coordinate of the top of the kasagi lintel.
        gate_width (float): Overall width of the mark, in points.
        color (tuple): (r, g, b) stroke color.
    """
    half = gate_width / 2
    pillar_x_left = center_x - half * 0.55
    pillar_x_right = center_x + half * 0.55
    pillar_bottom = top_y - (gate_width * 0.68)
    nuki_y = top_y - (gate_width * 0.185)

    c.setStrokeColorRGB(*color)
    c.setLineCap(1)

    # Kasagi: the top lintel, with upturned ends angling back toward center.
    c.setLineWidth(gate_width * 0.05)
    c.line(center_x - half, top_y, center_x + half, top_y)
    c.setLineWidth(gate_width * 0.042)
    c.line(center_x - half, top_y, center_x - half + gate_width * 0.11, top_y + gate_width * 0.1)
    c.line(center_x + half, top_y, center_x + half - gate_width * 0.11, top_y + gate_width * 0.1)

    # Nuki: the secondary crossbar beneath the kasagi.
    c.setLineWidth(gate_width * 0.036)
    c.line(center_x - half * 0.75, nuki_y, center_x + half * 0.75, nuki_y)

    # The two supporting pillars.
    c.setLineWidth(gate_width * 0.05)
    c.line(pillar_x_left, top_y, pillar_x_left, pillar_bottom)
    c.line(pillar_x_right, top_y, pillar_x_right, pillar_bottom)


def _draw_meter_bar(c, x, y, w, h, score):
    """
    Draws a horizontal "strength meter" gauge: an outlined container
    with a colored fill proportional to the score.

    The numeric score label is intentionally NOT drawn here - it is
    placed by the caller on the same line as the section title, so
    the title/score/bar block has consistent, uncrowded spacing
    regardless of where the bar is used.

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        x (float): Left x-coordinate of the meter.
        y (float): Bottom y-coordinate of the meter.
        w (float): Total width of the meter.
        h (float): Height of the meter. 16-18pt gives a substantial,
                    easy-to-read bar without overwhelming the page.
        score (int): Score between 0 and 100.
    """
    c.setStrokeColorRGB(*TEXT_MUTED)
    c.setLineWidth(1)
    c.roundRect(x, y, w, h, 5, fill=0, stroke=1)

    fill_width = max(2.0, w * (max(0, min(100, score)) / 100))
    c.setFillColorRGB(*_score_color(score))
    c.roundRect(x, y, fill_width, h, 5, fill=1, stroke=0)


# ------------------------------------------------------------------
# _wrap_text() / _build_overall_assessment()
# ------------------------------------------------------------------
def _wrap_text(c, text, font_name, font_size, max_width):
    """
    Wraps a string of text into a list of lines that each fit within
    max_width when rendered in the given font, using ReportLab's own
    string-width measurement (raw canvas drawing has no automatic
    text wrapping, unlike Platypus paragraphs).

    Args:
        c (canvas.Canvas): The active ReportLab canvas (used only to
                            measure string widths).
        text (str): The text to wrap.
        font_name (str): Font name to measure with.
        font_size (float): Font size to measure with.
        max_width (float): Maximum line width, in points.

    Returns:
        list[str]: Wrapped lines, ready to be drawn one per line.
    """
    words = text.split()
    lines = []
    current_line = ""

    for word in words:
        candidate = f"{current_line} {word}".strip()
        if c.stringWidth(candidate, font_name, font_size) <= max_width:
            current_line = candidate
        else:
            if current_line:
                lines.append(current_line)
            current_line = word

    if current_line:
        lines.append(current_line)

    return lines


def _build_overall_assessment(statistics, average_score_int):
    """
    Composes a short, data-driven security assessment paragraph from
    the vault's actual statistics, used to fill the "Security
    Insights" section on the summary page with genuinely useful
    content rather than leaving the page mostly blank.

    Args:
        statistics (dict): Aggregate statistics (see modules/kiroku.py).
        average_score_int (int): The vault's average score, 0-100.

    Returns:
        str: A 3-4 sentence assessment paragraph.
    """
    total = statistics.get("total_passwords", 0) or 0
    strong_pct = statistics.get("strong_percentage", 0.0) or 0.0
    weak_pct = statistics.get("weak_percentage", 0.0) or 0.0
    reuse_attempts = statistics.get("reuse_attempts", 0) or 0

    risk_level = shinpan.calculate_risk_level(average_score_int)
    grade = shinpan.calculate_grade(average_score_int)

    sentences = []

    if total == 0:
        sentences.append(
            "No passwords have been saved to this vault yet, so no risk posture can be "
            "calculated. Analyze and save a password from the KAGAMI dashboard to begin "
            "building a security history."
        )
    else:
        sentences.append(
            f"This vault carries an overall risk level of {risk_level} (grade {grade}), "
            f"based on an average score of {average_score_int}/100 across {total} saved "
            f"password{'s' if total != 1 else ''}."
        )

        if weak_pct > strong_pct:
            sentences.append(
                f"A significant share of stored passwords ({weak_pct:.1f}%) fall below "
                "recommended strength thresholds and should be rotated using KAGAMI's "
                "secure password generator."
            )
        else:
            sentences.append(
                f"The majority of stored passwords ({strong_pct:.1f}%) meet or exceed "
                "recommended strength thresholds, reflecting sound password hygiene."
            )

        if reuse_attempts > 0:
            sentences.append(
                f"KAGAMI has blocked {reuse_attempts} attempted password reuse "
                f"event{'s' if reuse_attempts != 1 else ''}, reducing exposure to "
                "credential-stuffing style attacks."
            )
        else:
            sentences.append(
                "No password reuse attempts have been detected, indicating good "
                "adherence to unique-password practices."
            )

        sentences.append(
            "Continued use of long, randomly generated passwords and periodic rotation "
            "is recommended to maintain this security posture."
        )

    return " ".join(sentences)


def _build_recommended_actions(statistics, average_score_int):
    """
    Composes 2-3 short, actionable next steps based on the vault's
    actual statistics, used to close out the summary page with
    concrete guidance rather than trailing empty space.

    Args:
        statistics (dict): Aggregate statistics (see modules/kiroku.py).
        average_score_int (int): The vault's average score, 0-100.

    Returns:
        list[str]: 2-3 short action strings.
    """
    weak_pct = statistics.get("weak_percentage", 0.0) or 0.0
    reuse_attempts = statistics.get("reuse_attempts", 0) or 0
    total = statistics.get("total_passwords", 0) or 0

    actions = []

    if total == 0:
        actions.append("Analyze a password from the KAGAMI dashboard to begin building a security history.")
        actions.append("Use the built-in generator to create a strong first password for your vault.")
        return actions

    if weak_pct > 0:
        actions.append(
            f"Rotate the {weak_pct:.1f}% of stored passwords rated Weak or Very Weak using "
            "KAGAMI's secure generator."
        )
    else:
        actions.append(
            "Continue reviewing stored passwords periodically to maintain current strength levels."
        )

    actions.append(
        "Use a unique, randomly generated password for every account to prevent credential reuse."
    )

    if reuse_attempts > 0:
        actions.append(
            "Review any accounts tied to blocked reuse attempts and confirm their passwords were changed."
        )
    else:
        actions.append(
            "Enable multi-factor authentication wherever available for an additional layer of protection."
        )

    return actions


# ------------------------------------------------------------------
# Page builders
# ------------------------------------------------------------------
def _draw_cover_page(c, width, height, generated_at, total_records):
    """
    Draws the report's cover page: KAGAMI branding, mirror motif,
    tagline, and top-level metadata.
    """
    _draw_background(c, width, height)
    center_x = width / 2

    # KAGAMI's locked logo mark: a vector Torii gate, identical in
    # every render regardless of font/glyph availability.
    _draw_torii_gate(c, center_x, height - 150, 130, NEON_CYAN)

    # A small kanji accent beneath the mark. Drawn through the
    # Japanese-font helper (never mixed directly into a Helvetica
    # string, which has no CJK glyphs and would render as blank boxes).
    _draw_japanese_or_fallback(c, center_x, height - 258, "鏡", "(Mirror)", 20, NEON_CYAN)

    c.setFillColorRGB(*TEXT_LIGHT)
    c.setFont("Helvetica-Bold", 40)
    c.drawCentredString(center_x, height - 300, "KAGAMI")

    c.setFillColorRGB(*NEON_PURPLE)
    c.setFont("Helvetica", 15)
    c.drawCentredString(center_x, height - 328, "Password Security Intelligence Report")

    c.setFillColorRGB(*NEON_MAGENTA)
    c.setFont("Helvetica-Oblique", 12)
    c.drawCentredString(center_x, height - 352, "Reflect  -  Analyze  -  Protect")

    c.setStrokeColorRGB(*NEON_CYAN)
    c.setLineWidth(1)
    c.line(center_x - 150, height - 375, center_x + 150, height - 375)

    c.setFillColorRGB(*TEXT_MUTED)
    c.setFont("Helvetica", 11)
    c.drawCentredString(center_x, height - 405, f"Generated: {generated_at}")
    c.drawCentredString(center_x, height - 423, f"Records analyzed: {total_records}")

    c.setFillColorRGB(*NEON_PURPLE)
    c.setFont("Helvetica-Bold", 9)
    c.drawCentredString(center_x, 90, "CONFIDENTIAL PASSWORD SECURITY ASSESSMENT REPORT")

    _draw_footer(c, width, "Cover", generated_at)


def _draw_summary_page(c, width, height, statistics, generated_at):
    """
    Draws the summary page: aggregate statistics, the strength meter
    gauge, the overall risk level / letter grade badges, and a
    data-driven "Security Insights" assessment - all derived from the
    average score across saved passwords, laid out with consistent
    spacing so the page reads as a complete, balanced report rather
    than a few lines followed by empty space.
    """
    _draw_background(c, width, height)
    left = 55
    right = width - 55
    content_width = right - left
    top = height - 80

    c.setFillColorRGB(*NEON_CYAN)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(left, top, "Password Summary & Risk Overview")
    c.setStrokeColorRGB(*NEON_PURPLE)
    c.setLineWidth(1)
    c.line(left, top - 10, right, top - 10)

    total = statistics.get("total_passwords", 0) or 0
    average_score = statistics.get("average_score", 0.0) or 0.0
    strong_pct = statistics.get("strong_percentage", 0.0) or 0.0
    weak_pct = statistics.get("weak_percentage", 0.0) or 0.0
    reuse_attempts = statistics.get("reuse_attempts", 0) or 0

    average_score_int = int(round(average_score))

    # --- Statistics rows ---
    stat_rows = [
        ("Total Passwords Saved", str(total)),
        ("Average Security Score", f"{average_score:.1f} / 100"),
        ("Strong Passwords", f"{strong_pct:.1f}%"),
        ("Weak Passwords", f"{weak_pct:.1f}%"),
        ("Blocked Reuse Attempts", str(reuse_attempts)),
    ]

    row_height = 26
    y = top - 52
    for label, value in stat_rows:
        c.setFillColorRGB(*TEXT_MUTED)
        c.setFont("Helvetica", 11)
        c.drawString(left, y, label)
        c.setFillColorRGB(*TEXT_LIGHT)
        c.setFont("Helvetica-Bold", 13)
        c.drawRightString(right, y, value)
        y -= row_height

    # --- Strength meter section ---
    # Generous, consistent spacing: a title/score header line, a clear
    # gap, then the (thicker) bar itself, so nothing feels crowded.
    meter_section_top = y - 20
    bar_height = 17

    c.setFillColorRGB(*NEON_CYAN)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(left, meter_section_top, "Overall Strength Meter")
    c.setFillColorRGB(*_score_color(average_score_int))
    c.setFont("Helvetica-Bold", 13)
    c.drawRightString(right, meter_section_top, f"{average_score_int} / 100")

    bar_top_y = meter_section_top - 28
    _draw_meter_bar(c, left, bar_top_y - bar_height, content_width, bar_height, average_score_int)

    # --- Risk level, strength label, and letter grade badges ---
    badge_label_y = bar_top_y - bar_height - 32
    c.setFillColorRGB(*TEXT_MUTED)
    c.setFont("Helvetica", 10)
    c.drawString(left, badge_label_y, "Strength Rating")
    c.drawString(left + 200, badge_label_y, "Risk Level")
    c.drawString(left + 360, badge_label_y, "Letter Grade")

    badge_value_y = badge_label_y - 22
    badge_color = _score_color(average_score_int)
    c.setFillColorRGB(*badge_color)
    c.setFont("Helvetica-Bold", 15)
    c.drawString(left, badge_value_y, shinpan.calculate_strength(average_score_int))
    c.drawString(left + 200, badge_value_y, shinpan.calculate_risk_level(average_score_int))
    c.drawString(left + 360, badge_value_y, shinpan.calculate_grade(average_score_int))

    # --- Security Insights: a data-driven assessment paragraph that
    #     fills the remainder of the page instead of leaving it blank,
    #     set inside a subtle panel to read as a distinct report section. ---
    insights_top = badge_value_y - 44

    c.setFillColorRGB(*NEON_CYAN)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(left, insights_top, "Security Insights")
    c.setStrokeColorRGB(*NEON_PURPLE)
    c.setLineWidth(0.75)
    c.line(left, insights_top - 8, right, insights_top - 8)

    assessment_text = _build_overall_assessment(statistics, average_score_int)
    body_font_size = 11
    line_height = 16.5
    text_max_width = content_width - 40
    wrapped_lines = _wrap_text(c, assessment_text, "Helvetica", body_font_size, text_max_width)

    panel_top = insights_top - 22
    panel_height = len(wrapped_lines) * line_height + 32
    panel_bottom = panel_top - panel_height

    c.setFillColorRGB(0.06, 0.06, 0.12)
    c.setStrokeColorRGB(*GRID_LINE)
    c.setLineWidth(0.75)
    c.roundRect(left, panel_bottom, content_width, panel_height, 6, fill=1, stroke=1)

    c.setFillColorRGB(*TEXT_LIGHT)
    c.setFont("Helvetica", body_font_size)
    text_y = panel_top - 4
    for line in wrapped_lines:
        text_y -= line_height
        c.drawString(left + 20, text_y, line)

    # --- Recommended Actions: short, data-aware next steps. Rather
    #     than leaving the remaining page height blank, this closes
    #     out the report with concrete guidance drawn from the same
    #     statistics used above. ---
    actions_top = panel_bottom - 34

    c.setFillColorRGB(*NEON_CYAN)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(left, actions_top, "Recommended Actions")
    c.setStrokeColorRGB(*NEON_PURPLE)
    c.setLineWidth(0.75)
    c.line(left, actions_top - 8, right, actions_top - 8)

    recommended_actions = _build_recommended_actions(statistics, average_score_int)
    action_y = actions_top - 30
    for action in recommended_actions:
        c.setFillColorRGB(*NEON_MAGENTA)
        c.setFont("Helvetica-Bold", 11)
        c.drawString(left, action_y, "\u2022")
        c.setFillColorRGB(*TEXT_LIGHT)
        c.setFont("Helvetica", 10.5)
        c.drawString(left + 16, action_y, action)
        action_y -= 22

    c.setFillColorRGB(*TEXT_MUTED)
    c.setFont("Helvetica-Oblique", 8.5)
    c.drawString(
        left, action_y - 12,
        "This assessment is generated automatically from KAGAMI's stored analysis history."
    )

    _draw_footer(c, width, "Summary", generated_at)


def _draw_suggestions_page(c, width, height, generated_at):
    """
    Draws the general security recommendations page. Since this
    report is built from aggregate saved history (fingerprints and
    metadata only - never plaintext passwords), suggestions here are
    best-practice guidance rather than per-password fixes; for
    password-specific suggestions, KAGAMI's live /analyze endpoint
    (backed by modules/kaizen.py) should be used instead.
    """
    _draw_background(c, width, height)
    left = 55
    top = height - 80

    c.setFillColorRGB(*NEON_CYAN)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(left, top, "General Security Recommendations")
    c.setStrokeColorRGB(*NEON_PURPLE)
    c.line(left, top - 10, width - 55, top - 10)

    c.setFillColorRGB(*TEXT_MUTED)
    c.setFont("Helvetica-Oblique", 9)
    c.drawString(
        left, top - 26,
        "Aggregate guidance based on this vault's overall history. For suggestions tailored"
    )
    c.drawString(left, top - 38, "to one specific password, use KAGAMI's live analysis dashboard.")

    suggestions = [
        "Use a unique, randomly generated password for every account - never reuse passwords across sites.",
        "Aim for at least 16 characters combining uppercase, lowercase, numbers, and symbols.",
        "Avoid dictionary words, names, dates, and predictable keyboard patterns such as 'qwerty'.",
        "Store and generate passwords with a reputable password manager rather than memorizing them.",
        "Enable multi-factor authentication (MFA) wherever available, in addition to a strong password.",
        "Rotate any password that appears in a known data breach immediately, even if it scores well here.",
        "Avoid predictable structures across accounts, such as 'Summer2025!' becoming 'Winter2025!'.",
        "Consider long passphrases built from unrelated words for accounts you must type manually and often.",
    ]

    y = top - 65
    for index, tip in enumerate(suggestions, start=1):
        c.setFillColorRGB(*NEON_MAGENTA)
        c.setFont("Helvetica-Bold", 11)
        c.drawString(left, y, f"{index:02d}")

        c.setFillColorRGB(*TEXT_LIGHT)
        c.setFont("Helvetica", 10.5)
        c.drawString(left + 26, y, tip)
        y -= 27

    _draw_footer(c, width, "Recommendations", generated_at)


def _draw_history_table(c, entries, width, height, generated_at):
    """
    Draws the paginated password history table: one row per saved
    record, showing score, strength, entropy, crack time, save
    timestamp, and a truncated fingerprint reference (never the
    bcrypt hash, and never a plaintext password).

    Handles pagination internally: calls c.showPage() between pages
    but NOT after the final page, so the caller can safely call
    c.save() immediately afterward without producing a blank
    trailing page.

    Args:
        c (canvas.Canvas): The active ReportLab canvas.
        entries (list[dict]): Password history records.
        width (float): Page width in points.
        height (float): Page height in points.
        generated_at (str): Human-readable generation timestamp.
    """
    rows_per_page = 24
    chunks = [entries[i:i + rows_per_page] for i in range(0, len(entries), rows_per_page)]
    if not chunks:
        chunks = [[]]

    total_pages = len(chunks)
    left = 55

    # Column x-offsets, relative to `left`, sized to fit within A4's
    # usable width (A4 width ~595pt, with 55pt margins on each side).
    col_offsets = {
        "index": 0,
        "score": 32,
        "strength": 80,
        "entropy": 155,
        "crack_time": 215,
        "saved_at": 320,
        "fingerprint": 420,
    }

    for page_index, chunk in enumerate(chunks):
        _draw_background(c, width, height)
        top = height - 80

        c.setFillColorRGB(*NEON_CYAN)
        c.setFont("Helvetica-Bold", 20)
        c.drawString(left, top, "Password History Summary")
        c.setStrokeColorRGB(*NEON_PURPLE)
        c.setLineWidth(1)
        c.line(left, top - 10, width - 55, top - 10)

        header_y = top - 35
        c.setFillColorRGB(*TEXT_MUTED)
        c.setFont("Helvetica-Bold", 8.5)
        c.drawString(left + col_offsets["index"], header_y, "#")
        c.drawString(left + col_offsets["score"], header_y, "Score")
        c.drawString(left + col_offsets["strength"], header_y, "Strength")
        c.drawString(left + col_offsets["entropy"], header_y, "Entropy")
        c.drawString(left + col_offsets["crack_time"], header_y, "Crack Time")
        c.drawString(left + col_offsets["saved_at"], header_y, "Saved At (UTC)")
        c.drawString(left + col_offsets["fingerprint"], header_y, "Fingerprint (ref.)")

        c.setStrokeColorRGB(*GRID_LINE)
        c.setLineWidth(0.75)
        c.line(left, header_y - 6, width - 55, header_y - 6)

        row_y = header_y - 22
        row_height = 20

        if not chunk:
            c.setFillColorRGB(*TEXT_MUTED)
            c.setFont("Helvetica-Oblique", 11)
            c.drawCentredString(width / 2, height / 2, "No password history has been recorded yet.")
        else:
            for row_index, entry in enumerate(chunk):
                absolute_index = page_index * rows_per_page + row_index + 1

                # Alternating row stripes for readability.
                if row_index % 2 == 1:
                    c.setFillColorRGB(*ROW_STRIPE)
                    c.rect(left - 4, row_y - 5, (width - 55) - (left - 4), row_height, fill=1, stroke=0)

                score = entry.get("score", 0)
                strength = entry.get("strength", "-")
                entropy = entry.get("entropy", 0.0)
                crack_time = entry.get("crack_time", "-")
                created_at = str(entry.get("created_at", ""))[:19].replace("T", " ")
                fingerprint = str(entry.get("sha256_fingerprint", ""))
                fingerprint_display = (fingerprint[:14] + "...") if len(fingerprint) > 14 else fingerprint

                c.setFillColorRGB(*TEXT_MUTED)
                c.setFont("Helvetica", 8.5)
                c.drawString(left + col_offsets["index"], row_y, str(absolute_index))

                c.setFillColorRGB(*_score_color(score if isinstance(score, (int, float)) else 0))
                c.setFont("Helvetica-Bold", 8.5)
                c.drawString(left + col_offsets["score"], row_y, str(score))

                c.setFillColorRGB(*TEXT_LIGHT)
                c.setFont("Helvetica", 8.5)
                c.drawString(left + col_offsets["strength"], row_y, str(strength))
                c.drawString(left + col_offsets["entropy"], row_y, f"{entropy}")
                c.drawString(left + col_offsets["crack_time"], row_y, str(crack_time)[:14])
                c.drawString(left + col_offsets["saved_at"], row_y, created_at)

                c.setFillColorRGB(*TEXT_MUTED)
                c.setFont("Helvetica", 8)
                c.drawString(left + col_offsets["fingerprint"], row_y, fingerprint_display)

                row_y -= row_height

        _draw_footer(c, width, f"History {page_index + 1}/{total_pages}", generated_at)

        if page_index < total_pages - 1:
            c.showPage()


# ------------------------------------------------------------------
# generate_pdf_report()  -- MAIN PUBLIC FUNCTION (PDF)
# ------------------------------------------------------------------
def generate_pdf_report(entries, statistics):
    """
    Generates a complete, styled, multi-page PDF report covering:
        1. Cover page (KAGAMI / mirror branding, tagline, timestamp)
        2. Password summary (aggregate stats, strength meter, risk
           score, letter grade)
        3. General security recommendations
        4. Paginated password history table (score, strength,
           entropy, crack time, save date, fingerprint reference)

    Every page includes a footer with KAGAMI branding, the current
    section label, and the generation timestamp.

    Args:
        entries (list[dict]): Password history records, as returned
                                by modules.kiroku.load_history().
        statistics (dict): Aggregate statistics, as returned by
                             modules.kiroku.statistics().

    Returns:
        str: Absolute filepath of the generated PDF, saved under the
             project's exports/ directory.

    Raises:
        RuntimeError: If PDF generation fails for any reason.
    """
    if not isinstance(entries, list):
        entries = []
    if not isinstance(statistics, dict):
        statistics = {}

    try:
        os.makedirs(EXPORTS_DIR, exist_ok=True)

        timestamp_tag = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"KAGAMI_Report_{timestamp_tag}.pdf"
        filepath = os.path.join(EXPORTS_DIR, filename)
        generated_at_display = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

        c = canvas.Canvas(filepath, pagesize=A4)
        width, height = A4

        _draw_cover_page(c, width, height, generated_at_display, len(entries))
        c.showPage()

        _draw_summary_page(c, width, height, statistics, generated_at_display)
        c.showPage()

        _draw_suggestions_page(c, width, height, generated_at_display)
        c.showPage()

        # Handles its own internal pagination/showPage() calls, and
        # deliberately does NOT showPage() after its final page.
        _draw_history_table(c, entries, width, height, generated_at_display)

        c.save()
        return filepath

    except Exception as exc:
        raise RuntimeError(f"Failed to generate PDF report: {exc}")


# ------------------------------------------------------------------
# generate_json_report()  -- MAIN PUBLIC FUNCTION (JSON)
# ------------------------------------------------------------------
def generate_json_report(entries, statistics):
    """
    Generates a structured JSON export of the password history and
    aggregate statistics.

    Args:
        entries (list[dict]): Password history records, as returned
                                by modules.kiroku.load_history().
        statistics (dict): Aggregate statistics, as returned by
                             modules.kiroku.statistics().

    Returns:
        str: Absolute filepath of the generated JSON file, saved
             under the project's exports/ directory.

    Raises:
        RuntimeError: If JSON generation fails for any reason.
    """
    if not isinstance(entries, list):
        entries = []
    if not isinstance(statistics, dict):
        statistics = {}

    try:
        os.makedirs(EXPORTS_DIR, exist_ok=True)

        timestamp_tag = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"KAGAMI_Report_{timestamp_tag}.json"
        filepath = os.path.join(EXPORTS_DIR, filename)

        report_payload = {
            "report_title": "KAGAMI Password Security Report",
            "generated_at": datetime.utcnow().isoformat(),
            "statistics": statistics,
            "history": entries
        }

        with open(filepath, "w", encoding="utf-8") as output_file:
            json.dump(report_payload, output_file, indent=2, ensure_ascii=False)

        return filepath

    except Exception as exc:
        raise RuntimeError(f"Failed to generate JSON report: {exc}")
