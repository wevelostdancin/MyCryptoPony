"""Doctor screen: tool availability and install hints."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import ScrollableContainer, Vertical
from textual.screen import Screen
from textual.widgets import Footer, Header, Static

from mycryptopony.doctor import doctor_report


class DoctorScreen(Screen[None]):
    """Plain report of the five tools and how to install missing ones."""

    BINDINGS = [("escape", "close", "Close"), ("d", "close", "Close")]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Vertical(
            Static("Doctor report", classes="section-title"),
            ScrollableContainer(
                Static(doctor_report(), id="doctor_report", markup=False),
                id="doctor_body",
            ),
            id="doctor_container",
        )
        yield Footer()

    def action_close(self) -> None:
        self.app.pop_screen()
