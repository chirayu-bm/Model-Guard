"""
Controlled Evaluation — Report Generator

Generates evaluation reports for extraction experiments.
Can produce both console output and PDF format.
"""

import os
import logging
from datetime import datetime

from fpdf import FPDF

logger = logging.getLogger(__name__)

EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(EVAL_DIR, "reports")


class EvaluationReport(FPDF):
    """Custom PDF for evaluation reports."""

    def header(self):
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(139, 92, 246)
        self.cell(0, 10, 'MODEL GUARD — EVALUATION REPORT', border=False,
                  new_x="LMARGIN", new_y="NEXT", align='C')
        self.set_font('Helvetica', '', 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 5, 'Controlled Model Extraction Evaluation', border=False,
                  new_x="LMARGIN", new_y="NEXT", align='C')
        self.line(10, self.get_y() + 3, 200, self.get_y() + 3)
        self.ln(8)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 7)
        self.set_text_color(100, 116, 139)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}} | {datetime.now().strftime("%Y-%m-%d %H:%M")}',
                  align='C')


def generate_evaluation_pdf(metrics: dict, risk_scores: dict = None) -> str:
    """
    Generate a PDF evaluation report.

    Returns:
        Filepath of the generated PDF.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)

    pdf = EvaluationReport()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # Title
    pdf.set_font('Helvetica', 'B', 16)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 12, 'Controlled Model Extraction Evaluation', new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.ln(8)

    def section(title):
        pdf.set_font('Helvetica', 'B', 11)
        pdf.set_text_color(139, 92, 246)
        pdf.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    def stat(label, value):
        pdf.set_font('Helvetica', '', 9)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(8)
        pdf.cell(70, 6, label)
        pdf.set_font('Helvetica', 'B', 9)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 6, str(value), new_x="LMARGIN", new_y="NEXT")

    # Target Model
    section('TARGET MODEL')
    stat('Model Type', 'Multinomial Naive Bayes + TF-IDF')
    stat('Task', 'SMS Spam Detection')
    stat('Original Accuracy', f"{metrics['original_accuracy']:.1%}")

    pdf.ln(4)

    # Attack Results
    section('EXTRACTION ATTACK RESULTS')
    stat('Queries Sent', metrics['total_queries'])
    stat('Queries Detected', metrics['detected_queries'])
    stat('Queries Suppressed', metrics['suppressed_queries'])

    pdf.ln(4)

    # Extraction Risk Assessment
    if risk_scores:
        section('EXTRACTION RISK ASSESSMENT')
        stat('Similarity Score', risk_scores.get('similarity_score', 0))
        stat('Boundary Probing Score', risk_scores.get('boundary_probing_score', 0))
        stat('Confidence Harvesting', risk_scores.get('confidence_harvesting_score', 0))
        stat('Systematic Querying', risk_scores.get('systematic_querying_score', 0))
        stat('Overall Risk', risk_scores.get('overall_risk', 'N/A'))
        pdf.ln(4)

    # Clone Results
    section('CLONE MODEL RESULTS')
    stat('Clone Accuracy (No Protection)', f"{metrics['clone_accuracy_no_protection']:.1%}")
    stat('Clone Accuracy (With Protection)', f"{metrics['clone_accuracy_with_protection']:.1%}")

    pdf.ln(4)

    # Detection Results
    section('DETECTION RESULTS')
    stat('Detection Rate', f"{metrics['detection_rate']:.1f}%")
    stat('Response Suppression Rate', f"{metrics['suppression_rate']:.1f}%")
    stat('Accuracy Drop', f"{metrics['accuracy_drop']:.1%}")

    pdf.ln(4)

    # Verdict
    section('VERDICT')
    pdf.set_font('Helvetica', 'B', 10)
    if metrics['accuracy_drop'] >= 0.15:
        pdf.set_text_color(34, 197, 94)
    elif metrics['accuracy_drop'] >= 0.05:
        pdf.set_text_color(234, 179, 8)
    else:
        pdf.set_text_color(239, 68, 68)
    pdf.cell(8)
    pdf.multi_cell(0, 6, f"{metrics['verdict_symbol']} {metrics['verdict']}")

    # Save
    filename = f"extraction_evaluation_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)
    pdf.output(filepath)

    logger.info("Evaluation report generated: %s", filepath)
    return filepath
