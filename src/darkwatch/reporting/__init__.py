"""Assessment report: JSON contract plus HTML and PDF views."""

from darkwatch.reporting.build import build_report
from darkwatch.reporting.render import PdfUnavailableError, render_html, render_pdf

__all__ = ["PdfUnavailableError", "build_report", "render_html", "render_pdf"]
