"""Adaptive session tracking and polling monitor for Home Connect hobs."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .client import (
    HobStatusSnapshot,
    HomeConnectAPIError,
    HomeConnectClient,
    is_hob_active,
    parse_hob_status,
)


@dataclass(slots=True)
class HobSession:
    """Measured cooking session between a hob becoming active and returning to inactive."""

    ha_id: str
    device_name: str
    started_at: str
    ended_at: str | None = None
    active_seconds: float | None = None
    zones_used: list[str] = field(default_factory=list)
    peak_power_by_zone: dict[str, int] = field(default_factory=dict)
    _start_mono: float = field(default=0.0, repr=False)


class HobSessionTracker:
    """Pure state machine for tracking hob cooking sessions."""

    def __init__(
        self,
        ha_id: str,
        *,
        device_name: str = "Hob",
        standby_interval: float = 15.0,
        active_interval: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc).astimezone(),
    ) -> None:
        self.ha_id = ha_id
        self.device_name = device_name
        self.standby_interval = standby_interval
        self.active_interval = active_interval
        self._clock = clock
        self._wall_clock = wall_clock
        self.active_session: HobSession | None = None
        self.last_completed_session: HobSession | None = None

    @property
    def current_elapsed_seconds(self) -> float:
        """Elapsed seconds of the active hob session, or 0.0 when inactive."""
        if self.active_session is None:
            return 0.0
        return round(max(0.0, self._clock() - self.active_session._start_mono), 1)

    def update(self, snapshot: HobStatusSnapshot) -> tuple[bool, float, HobSession | None]:
        """Process one hob snapshot; returns (is_active, recommended_interval_s, completed_session)."""
        active = is_hob_active(snapshot)
        now_mono = self._clock()
        now_iso = self._wall_clock().isoformat(timespec="seconds")

        if active:
            if self.active_session is None:
                self.active_session = HobSession(
                    ha_id=self.ha_id,
                    device_name=self.device_name,
                    started_at=now_iso,
                    _start_mono=now_mono,
                )
            sess = self.active_session
            for zone_id, zone in snapshot.zones.items():
                if zone.is_active and zone_id not in sess.zones_used:
                    sess.zones_used.append(zone_id)
                if zone.power_level is not None and zone.power_level > 0:
                    prev = sess.peak_power_by_zone.get(zone_id, 0)
                    if zone.power_level > prev:
                        sess.peak_power_by_zone[zone_id] = zone.power_level
            return True, self.active_interval, None

        completed: HobSession | None = None
        if self.active_session is not None:
            sess = self.active_session
            sess.ended_at = now_iso
            sess.active_seconds = round(max(0.0, now_mono - sess._start_mono), 1)
            self.active_session = None
            self.last_completed_session = sess
            completed = sess

        return False, self.standby_interval, completed


class HobMonitor:
    """Polls a Home Connect hob at standby_interval and speeds up to active_interval when running."""

    def __init__(
        self,
        client: HomeConnectClient,
        ha_id: str,
        *,
        device_name: str = "Hob",
        standby_interval: float = 15.0,
        active_interval: float = 5.0,
    ) -> None:
        self.client = client
        self.ha_id = ha_id
        self.tracker = HobSessionTracker(
            ha_id,
            device_name=device_name,
            standby_interval=standby_interval,
            active_interval=active_interval,
        )

    def poll_once(self) -> tuple[HobStatusSnapshot, float, HobSession | None]:
        """Execute one poll cycle and return (snapshot, next_interval_s, completed_session)."""
        status = self.client.get_status(self.ha_id)
        settings = self.client.get_settings(self.ha_id)
        snap = parse_hob_status(status, settings)
        _, interval, completed = self.tracker.update(snap)
        return snap, interval, completed

    def run(
        self,
        *,
        on_tick: Callable[[HobStatusSnapshot, float], None] | None = None,
        on_complete: Callable[[HobSession], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
        max_polls: int | None = None,
    ) -> None:
        """Run the adaptive polling loop until interrupted or max_polls is reached."""
        polls = 0
        while max_polls is None or polls < max_polls:
            interval = self.tracker.standby_interval
            try:
                snap, interval, completed = self.poll_once()
                polls += 1
                if on_tick:
                    on_tick(snap, interval)
                if completed and on_complete:
                    on_complete(completed)
            except HomeConnectAPIError as exc:
                if on_error:
                    on_error(exc)
            except Exception as exc:
                if on_error:
                    on_error(exc)
            if max_polls is not None and polls >= max_polls:
                break
            time.sleep(interval)
