"""Views package: one module per navigation page."""
from views.overview import render_overview
from views.results import render_results
from views.before_after import render_before_after
from views.reports import render_reports

__all__ = ["render_overview", "render_results", "render_before_after", "render_reports"]
