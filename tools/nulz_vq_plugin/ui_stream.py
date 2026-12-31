"""Optional Qt UI integration for Nissan VQ HR CAN telemetry stream controls.

Imported lazily inside ``VqPlatformPlugin.register_ui(ctx)`` so ``register_core()``
and headless/CI environments remain 100% toolkit-free. Uses only public
``nulz_studio_sdk`` UI extension slots and native ``PySide6`` widgets (zero custom
QSS overrides, inheriting Studio's active Fusion style and palette).
"""

from __future__ import annotations

import contextlib
from typing import Any

from nulz_studio_sdk import MenuContribution, MenuItemSpec, StatusPillSpec, UiPluginContext
from PySide6.QtCore import QObject, QPointF, QRect, QRectF, QSignalBlocker, QSize, Qt, QTimer
from PySide6.QtGui import (
    QColor,
    QIcon,
    QMouseEvent,
    QPainter,
    QPaintEvent,
    QPalette,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QMenu,
    QMessageBox,
    QStyle,
    QStyleOptionButton,
    QStyleOptionToolButton,
    QToolButton,
    QWidget,
    QWidgetAction,
)

from .stream_state import (
    VQ_DEFAULT_CAN_ID,
    VqStreamController,
    VqStreamSnapshot,
)

VQ_TOOLBAR_ID = "vq"
VQ_TOOLBAR_TITLE = "Nissan VQ HR"
VQ_STREAM_PILL_ID = "vq.stream"
VQ_MENU_ID = "vq.telemetry"

_MENU_ACTION_START = "vq.telemetry.start"
_MENU_ACTION_STOP = "vq.telemetry.stop"
_MENU_ACTION_AUTOSTART_ON = "vq.telemetry.autostart_on"
_MENU_ACTION_AUTOSTART_OFF = "vq.telemetry.autostart_off"

_ICON_LOGICAL_PX = 14
_SPINNER_STEPS = 8
_SPINNER_INTERVAL_MS = 120


def _stream_icon_color(window: object, snap: VqStreamSnapshot) -> str:
    """Resolve semantic icon tint from ``window.theme`` matching Studio's toolbar icons."""
    theme = getattr(window, "theme", None)
    is_dark = bool(getattr(theme, "is_dark", True))
    if (snap.stream_active and snap.listen_only) or snap.pending_stream_action is not None:
        return str(getattr(theme, "amber", "#ffc34c" if is_dark else "#854d00"))
    if snap.stream_active:
        return str(getattr(theme, "green", "#62ca63" if is_dark else "#156e32"))
    return str(getattr(theme, "soft", "#bdbdbd" if is_dark else "#3a3a3a"))


def _stream_icon(
    *,
    active: bool,
    color_hex: str,
    pending: bool = False,
    spinner_step: int = 0,
    size_px: int = _ICON_LOGICAL_PX,
) -> QIcon:
    """Render crisp HiDPI play/stop/spinner vector icon matching Studio's 24x24 icon proportions."""
    dpr = 2
    pm = QPixmap(size_px * dpr, size_px * dpr)
    pm.setDevicePixelRatio(float(dpr))
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    scale = size_px / 24.0
    if pending:
        arc_rect = QRectF(4.5 * scale, 4.5 * scale, 15.0 * scale, 15.0 * scale)
        track_col = QColor(color_hex)
        track_col.setAlpha(64)
        track_pen = QPen(track_col, 2.2 * scale)
        track_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(track_pen)
        painter.drawEllipse(arc_rect)

        arc_pen = QPen(QColor(color_hex), 2.2 * scale)
        arc_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(arc_pen)
        start_deg = 90 - (spinner_step % _SPINNER_STEPS) * (360 // _SPINNER_STEPS)
        painter.drawArc(arc_rect, start_deg * 16, -240 * 16)
    elif active:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color_hex))
        rect = QRectF(6.0 * scale, 6.0 * scale, 12.0 * scale, 12.0 * scale)
        r = 1.8 * scale
        painter.drawRoundedRect(rect, r, r)
    else:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color_hex))
        poly = QPolygonF(
            [
                QPointF(7.0 * scale, 4.5 * scale),
                QPointF(20.0 * scale, 12.0 * scale),
                QPointF(7.0 * scale, 19.5 * scale),
            ]
        )
        painter.drawPolygon(poly)
    painter.end()
    icon = QIcon(pm)
    if active or pending:
        icon.addPixmap(pm, QIcon.Mode.Disabled)
    return icon


def _button_label(snap: VqStreamSnapshot) -> str:
    if snap.stream_active and snap.listen_only:
        return "Read-Only"
    if snap.pending_stream_action == "starting":
        return "Starting..."
    if snap.pending_stream_action == "stopping":
        return "Stopping..."
    if snap.stream_active:
        return "Stop"
    return "Stream"


def _autostart_tooltip_line(snap: VqStreamSnapshot) -> str:
    if snap.autostart_enabled is None:
        return "Autostart on Key-On: Unknown (stream OFF)"
    return f"Autostart on Key-On: {snap.autostart_badge}"


def _stream_tooltip(snap: VqStreamSnapshot) -> str:
    lines = [snap.header_text, _autostart_tooltip_line(snap)]
    notice = snap.block_reason or snap.last_error or snap.last_cmd_error_text
    if notice:
        lines.append(notice)
    return "\n".join(lines)


class _SplitStreamButton(QToolButton):
    """Unified Fusion split button painting one seamless capsule with a crisp etched divider."""

    @staticmethod
    def _draw_split_divider(
        painter: QPainter,
        opt: QStyleOptionToolButton,
        div_x: int,
    ) -> None:
        is_dark = opt.palette.window().color().lightness() < 96
        enabled = bool(opt.state & QStyle.StateFlag.State_Enabled)
        if is_dark:
            div_col = QColor("#525252" if enabled else "#464646")
        else:
            div_col = QColor("#c8c8c8" if enabled else "#d6d6d6")
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, on=False)
        painter.setPen(div_col)
        painter.drawLine(div_x, opt.rect.top() + 4, div_x, opt.rect.bottom() - 4)
        painter.restore()

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        del event
        opt = QStyleOptionToolButton()
        self.initStyleOption(opt)
        style = self.style()
        painter = QPainter(self)

        panel_opt = QStyleOptionToolButton(opt)
        panel_opt.features &= ~QStyleOptionToolButton.ToolButtonFeature.MenuButtonPopup
        panel_opt.features &= ~QStyleOptionToolButton.ToolButtonFeature.HasMenu
        panel_opt.subControls = QStyle.SubControl.SC_ToolButton
        is_menu_down = bool(
            (opt.activeSubControls & QStyle.SubControl.SC_ToolButtonMenu)
            and (opt.state & (QStyle.StateFlag.State_Sunken | QStyle.StateFlag.State_On))
        )
        is_main_down = bool(
            (opt.activeSubControls & QStyle.SubControl.SC_ToolButton)
            and (opt.state & QStyle.StateFlag.State_Sunken)
        )
        if is_menu_down or is_main_down:
            panel_opt.state &= ~(QStyle.StateFlag.State_Sunken | QStyle.StateFlag.State_On)
            panel_opt.state |= QStyle.StateFlag.State_Raised
        style.drawPrimitive(QStyle.PrimitiveElement.PE_PanelButtonTool, panel_opt, painter, self)

        menu_rect = style.subControlRect(
            QStyle.ComplexControl.CC_ToolButton,
            opt,
            QStyle.SubControl.SC_ToolButtonMenu,
            self,
        )
        main_rect = style.subControlRect(
            QStyle.ComplexControl.CC_ToolButton,
            opt,
            QStyle.SubControl.SC_ToolButton,
            self,
        )

        if is_main_down or is_menu_down:
            clip_rect = main_rect if is_main_down else menu_rect
            painter.save()
            painter.setClipRect(clip_rect.adjusted(1, 1, -1, -1))
            press_opt = QStyleOptionToolButton(panel_opt)
            press_opt.state &= ~QStyle.StateFlag.State_Raised
            press_opt.state |= QStyle.StateFlag.State_Sunken
            style.drawPrimitive(
                QStyle.PrimitiveElement.PE_PanelButtonTool, press_opt, painter, self
            )
            painter.restore()

        self._draw_split_divider(painter, opt, menu_rect.left())

        label_opt = QStyleOptionToolButton(opt)
        label_opt.rect = main_rect
        if not is_main_down:
            label_opt.state &= ~(QStyle.StateFlag.State_Sunken | QStyle.StateFlag.State_On)
        style.drawControl(QStyle.ControlElement.CE_ToolButtonLabel, label_opt, painter, self)

        aw = min(10, max(6, menu_rect.width() - 4))
        ah = 8
        arrow_opt = QStyleOptionToolButton(opt)
        arrow_opt.rect = QRect(
            menu_rect.center().x() - aw // 2,
            menu_rect.center().y() - ah // 2 + 1,
            aw,
            ah,
        )
        style.drawPrimitive(QStyle.PrimitiveElement.PE_IndicatorArrowDown, arrow_opt, painter, self)
        painter.end()


class _AutostartCheckBox(QCheckBox):
    """Native Fusion checkbox with legible dark-mode box edge and crisp indeterminate dash."""

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        opt = QStyleOptionButton()
        self.initStyleOption(opt)
        is_partial = self.checkState() == Qt.CheckState.PartiallyChecked
        if is_partial:
            # Render an empty native box first, then draw a crisp horizontal dash instead of
            # Fusion's ambiguous solid square.
            base_opt = QStyleOptionButton(opt)
            base_opt.state &= ~(QStyle.StateFlag.State_NoChange | QStyle.StateFlag.State_On)
            base_opt.state |= QStyle.StateFlag.State_Off
            painter = QPainter(self)
            self.style().drawControl(QStyle.ControlElement.CE_CheckBox, base_opt, painter, self)
        else:
            super().paintEvent(event)
            painter = QPainter(self)

        ind = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, opt, self)
        is_dark = opt.palette.window().color().lightness() < 96
        hovered = bool(opt.state & QStyle.StateFlag.State_MouseOver)
        enabled = bool(opt.state & QStyle.StateFlag.State_Enabled)
        if is_dark:
            edge = QColor(
                "#6a6a6a" if (hovered and enabled) else ("#4e4e4e" if enabled else "#363636")
            )
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, on=False)
            painter.setPen(edge)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRect(ind.adjusted(0, 0, -1, -1))
            painter.restore()
        if is_partial:
            dash_col = opt.palette.color(
                QPalette.ColorGroup.Active if enabled else QPalette.ColorGroup.Disabled,
                QPalette.ColorRole.WindowText,
            )
            dash_w = max(6, ind.width() - 6)
            dash_h = 2
            dash_x = ind.center().x() - dash_w // 2
            dash_y = ind.center().y() - dash_h // 2 + 1
            painter.fillRect(QRect(dash_x, dash_y, dash_w, dash_h), dash_col)
        painter.end()


class _PopupRowContainer(QWidget):
    """Padded popup row whose full area forwards clicks to its checkbox."""

    def __init__(self, parent: QWidget, checkbox: QCheckBox) -> None:
        super().__init__(parent)
        self._checkbox = checkbox

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if (
            event.button() == Qt.MouseButton.LeftButton
            and self.rect().contains(event.position().toPoint())
            and self._checkbox.isEnabled()
        ):
            self._checkbox.click()
            event.accept()
            return
        super().mouseReleaseEvent(event)


class _StreamPopupMenu(QMenu):
    """Native Fusion dropdown popup with a crisp palette border visible on dark surfaces."""

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        super().paintEvent(event)
        pal = self.palette()
        is_dark = pal.window().color().lightness() < 96
        border_col = pal.color(QPalette.ColorRole.Light if is_dark else QPalette.ColorRole.Dark)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, on=False)
        painter.setPen(border_col)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRect(self.rect().adjusted(0, 0, -1, -1))
        painter.end()


class _VqStreamUiBridge:
    """Owns the native VQ stream split toolbar button, Autostart popup, and ECU submenu."""

    def __init__(self, ctx: UiPluginContext, *, base_can_id: int) -> None:
        self._ctx = ctx
        self._window = ctx.window
        self._state = VqStreamController(base_can_id=base_can_id)
        self._pill: QToolButton | None = None
        self._dropdown_menu: QMenu | None = None
        self._dd_container: QWidget | None = None
        self._dd_auto_checkbox: QCheckBox | None = None
        self._menu_actions: dict[str, Any] = {}
        self._autostart_known: bool | None = None
        self._spinner_phase: int = 0
        self._pending_timer: QTimer | None = QTimer(
            self._window if isinstance(self._window, QObject) else None
        )
        self._pending_timer.setInterval(_SPINNER_INTERVAL_MS)
        self._pending_timer.timeout.connect(self._on_pending_tick)
        self._disposed: bool = False
        self._last_visual_sig: tuple[Any, ...] | None = None

        ctx.register_toolbar(VQ_TOOLBAR_ID, VQ_TOOLBAR_TITLE)
        ctx.register_status_pill(
            StatusPillSpec(
                pill_id=VQ_STREAM_PILL_ID,
                label="Stream",
                tooltip="Start / Stop Nissan VQ HR CAN telemetry stream",
                order=10,
                factory=self._create_pill_widget,
            )
        )
        ctx.register_menu(
            MenuContribution(
                menu_id=VQ_MENU_ID,
                title="VQ CAN Telemetry",
                parent_menu="ecu",
                order=40,
                items=(
                    MenuItemSpec(
                        item_id=_MENU_ACTION_START,
                        label="Start Telemetry Stream",
                        order=10,
                        handler=self.start_stream,
                    ),
                    MenuItemSpec(
                        item_id=_MENU_ACTION_STOP,
                        label="Stop Telemetry Stream",
                        order=20,
                        handler=self.stop_stream,
                    ),
                    MenuItemSpec(
                        item_id=_MENU_ACTION_AUTOSTART_ON,
                        label="Enable Autostart on Key-On...",
                        separator_before=True,
                        order=30,
                        handler=lambda: self.prompt_autostart(enabled=True),
                    ),
                    MenuItemSpec(
                        item_id=_MENU_ACTION_AUTOSTART_OFF,
                        label="Disable Autostart on Key-On...",
                        order=40,
                        handler=lambda: self.prompt_autostart(enabled=False),
                    ),
                ),
            )
        )
        for arb_id in self._state.stream_can_ids:
            ctx.register_can_rx_listener(arb_id, self._on_can_rx, live_only=True)
        ctx.register_bus_lifecycle_listener(self._on_bus_lifecycle)
        ctx.register_chrome_sync_listener(self._on_chrome_sync)
        ctx.register_theme_listener(self._on_theme_changed)
        ctx.register_menu_state_listener(self._on_menu_state_sync)
        ctx.register_shutdown_listener(self._dispose)
        ctx.add_cleanup(self._dispose)

    @property
    def stream_controller(self) -> VqStreamController:
        return self._state

    def _build_dropdown_menu(self, parent: QWidget) -> QMenu:
        menu = _StreamPopupMenu(parent)
        menu.setObjectName("VqStreamMenu")

        cb = _AutostartCheckBox("Autostart on Key-On", menu)
        cb.setObjectName("VqAutostartCheckbox")
        cb.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        cb.setTristate(False)
        cb.clicked.connect(self._on_autostart_checkbox_clicked)

        container = _PopupRowContainer(menu, cb)
        container.setObjectName("VqStreamMenuContent")
        lay = QHBoxLayout(container)
        lay.setContentsMargins(10, 6, 10, 6)
        lay.setSpacing(0)
        lay.addWidget(cb)

        action = QWidgetAction(menu)
        action.setDefaultWidget(container)
        menu.addAction(action)
        menu.aboutToShow.connect(self._on_dropdown_about_to_show)

        self._dd_container = container
        self._dd_auto_checkbox = cb
        return menu

    def _create_pill_widget(self, parent: QWidget) -> QToolButton:
        btn = _SplitStreamButton(parent)
        btn.setObjectName("VqStreamPillBtn")
        btn.setAutoRaise(False)
        btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        btn.setIconSize(QSize(_ICON_LOGICAL_PX, _ICON_LOGICAL_PX))
        btn.setPopupMode(QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        btn.setAttribute(Qt.WidgetAttribute.WA_AlwaysShowToolTips, True)  # noqa: FBT003

        self._dropdown_menu = self._build_dropdown_menu(btn)
        btn.setMenu(self._dropdown_menu)
        btn.clicked.connect(self._toggle_stream)
        self._pill = btn
        self._last_visual_sig = None
        self.sync_ui(force=True)
        return btn

    def _on_dropdown_about_to_show(self) -> None:
        if self._disposed:
            return
        self.sync_ui(force=True)

    def _on_autostart_checkbox_clicked(self, checked: bool) -> None:  # noqa: FBT001
        if self._disposed:
            return
        if self._dropdown_menu is not None:
            with contextlib.suppress(RuntimeError):
                self._dropdown_menu.close()
        want_enabled = (
            (not self._autostart_known) if self._autostart_known is not None else bool(checked)
        )
        self.prompt_autostart(enabled=want_enabled)

    def _toggle_stream(self) -> None:
        if self._disposed:
            return
        snap = self._state.snapshot(self._ctx.controller)
        if snap.pending_stream_action is not None:
            self.sync_ui(force=False)
            return
        if snap.stream_active:
            self.stop_stream()
        else:
            self.start_stream()

    def _on_pending_tick(self) -> None:
        if self._disposed:
            return
        self._spinner_phase = (self._spinner_phase + 1) % _SPINNER_STEPS
        self.sync_ui(force=False)

    def _sync_pending_timer(self, *, pending: bool) -> None:
        timer = self._pending_timer
        if timer is None:
            return
        with contextlib.suppress(RuntimeError):
            if pending:
                if not timer.isActive():
                    self._spinner_phase = 0
                    timer.start(_SPINNER_INTERVAL_MS)
            else:
                if timer.isActive():
                    timer.stop()
                self._spinner_phase = 0

    def _on_can_rx(self, arb_id: int, payload: bytes) -> None:
        if self._disposed:
            return
        self._state.on_can_frame(arb_id, payload)
        self.sync_ui(force=False)

    def _on_bus_lifecycle(self, event: str) -> None:
        if self._disposed:
            return
        self._state.on_bus_lifecycle(event)
        self.sync_ui(force=True)

    def _on_chrome_sync(self, *_args: object) -> None:
        if self._disposed:
            return
        self.sync_ui(force=False)

    def _on_theme_changed(self, *_args: object) -> None:
        if self._disposed:
            return
        self._last_visual_sig = None
        self.sync_ui(force=True)

    def _sync_ecu_menu_actions(self, snap: VqStreamSnapshot) -> None:
        if not self._menu_actions:
            return
        can_tx = snap.can_tx_ready
        busy = snap.pending_stream_action is not None
        for act_id, enabled in (
            (_MENU_ACTION_START, can_tx and not busy and not snap.stream_active),
            (_MENU_ACTION_STOP, can_tx and not busy and snap.stream_active),
            (_MENU_ACTION_AUTOSTART_ON, can_tx and not busy),
            (_MENU_ACTION_AUTOSTART_OFF, can_tx and not busy),
        ):
            act = self._menu_actions.get(act_id)
            if act is not None:
                with contextlib.suppress(RuntimeError):
                    act.setEnabled(enabled)

    def _on_menu_state_sync(self, actions: dict[str, Any]) -> None:
        if self._disposed:
            return
        for act_id in (
            _MENU_ACTION_START,
            _MENU_ACTION_STOP,
            _MENU_ACTION_AUTOSTART_ON,
            _MENU_ACTION_AUTOSTART_OFF,
        ):
            act = actions.get(act_id)
            if act is not None:
                self._menu_actions[act_id] = act
        snap = self.sync_ui(force=False)
        self._sync_ecu_menu_actions(snap)

    def _apply_pill_and_menu(self, snap: VqStreamSnapshot) -> None:
        self._autostart_known = snap.autostart_enabled
        busy = snap.pending_stream_action is not None
        icon = _stream_icon(
            active=snap.stream_active,
            color_hex=_stream_icon_color(self._window, snap),
            pending=busy,
            spinner_step=self._spinner_phase,
        )
        if self._pill is not None:
            with contextlib.suppress(RuntimeError):
                self._pill.setIcon(icon)
                self._pill.setText(_button_label(snap))
                self._pill.setToolTip(_stream_tooltip(snap))
                self._pill.setEnabled(snap.can_tx_ready and not busy)
        if busy and self._dropdown_menu is not None:
            with contextlib.suppress(RuntimeError):
                self._dropdown_menu.close()
        self._sync_ecu_menu_actions(snap)
        if self._dd_auto_checkbox is None:
            return
        with contextlib.suppress(RuntimeError):
            cb = self._dd_auto_checkbox
            _blocker = QSignalBlocker(cb)
            cb.setEnabled(snap.can_tx_ready and not busy)
            if snap.autostart_enabled is True:
                label = (
                    "Autostart on Key-On"
                    if snap.autostart_saved is True
                    else "Autostart on Key-On (Pending)"
                )
                cb.setText(label)
                cb.setCheckState(Qt.CheckState.Checked)
            elif snap.autostart_enabled is False:
                label = (
                    "Autostart on Key-On (Pending)"
                    if snap.autostart_saved is False
                    else "Autostart on Key-On"
                )
                cb.setText(label)
                cb.setCheckState(Qt.CheckState.Unchecked)
            else:
                cb.setText("Autostart on Key-On")
                cb.setCheckState(Qt.CheckState.PartiallyChecked)
            cb.setToolTip(_autostart_tooltip_line(snap))
            del _blocker
            if self._dd_container is not None:
                self._dd_container.adjustSize()
            if self._dropdown_menu is not None:
                self._dropdown_menu.adjustSize()

    def sync_ui(self, *, force: bool = False) -> VqStreamSnapshot:
        """Refresh toolbar split button, audio cues, and dropdown menu from live state."""
        snap = self._state.snapshot(self._ctx.controller)
        cue = self._state.consume_audio_cue(snap)
        if cue is not None:
            self._ctx.play_audio_cue(cue)

        is_pending = snap.pending_stream_action is not None
        self._sync_pending_timer(pending=is_pending)
        spinner_phase = self._spinner_phase if is_pending else 0
        theme = getattr(self._window, "theme", None)
        theme_key = (bool(getattr(theme, "is_dark", True)), str(getattr(theme, "name", "")))
        vis_sig = (snap, theme_key, spinner_phase)
        if not force and vis_sig == self._last_visual_sig:
            return snap
        self._last_visual_sig = vis_sig
        self._apply_pill_and_menu(snap)
        return snap

    def start_stream(self) -> None:
        if self._disposed:
            return
        snap = self._state.snapshot(self._ctx.controller)
        if snap.pending_stream_action is not None:
            self.sync_ui(force=False)
            return
        self._state.send_start(self._ctx.controller)
        self.sync_ui(force=True)

    def stop_stream(self) -> None:
        if self._disposed:
            return
        snap = self._state.snapshot(self._ctx.controller)
        if snap.pending_stream_action is not None:
            self.sync_ui(force=False)
            return
        self._state.send_stop(self._ctx.controller)
        self.sync_ui(force=True)

    def prompt_autostart(self, *, enabled: bool) -> None:
        if self._disposed:
            return
        snap = self._state.snapshot(self._ctx.controller)
        if not snap.can_tx_ready or snap.pending_stream_action is not None:
            self.sync_ui(force=True)
            return

        parent_w = self._window if isinstance(self._window, QWidget) else None
        action_verb = "Enable" if enabled else "Disable"
        reply = QMessageBox.question(
            parent_w,
            f"{action_verb} VQ Telemetry Autostart",
            (
                f"{action_verb} automatic telemetry streaming on ignition key-on?\n\n"
                "This command writes to ECU non-volatile memory (EEPROM) and persists "
                "across ignition cycles."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if self._disposed:
            return
        if reply != QMessageBox.StandardButton.Yes:
            self.sync_ui(force=True)
            return
        self._state.send_autostart(self._ctx.controller, enabled=enabled, confirmed=True)
        self.sync_ui(force=True)

    def _dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        timer = self._pending_timer
        self._pending_timer = None
        if timer is not None:
            with contextlib.suppress(RuntimeError):
                timer.stop()
                timer.deleteLater()
        self._state.reset()
        menu = self._dropdown_menu
        self._dropdown_menu = None
        if menu is not None:
            with contextlib.suppress(RuntimeError):
                menu.hide()
                menu.deleteLater()
        self._pill = None
        self._dd_container = None
        self._dd_auto_checkbox = None
        self._menu_actions.clear()


def register_vq_stream_ui(
    ctx: UiPluginContext,
    *,
    base_can_id: int = VQ_DEFAULT_CAN_ID,
) -> _VqStreamUiBridge:
    """Mount VQ CAN telemetry toolbar, split Stream button, and ECU submenu."""
    return _VqStreamUiBridge(ctx, base_can_id=base_can_id)


__all__ = [
    "VQ_MENU_ID",
    "VQ_STREAM_PILL_ID",
    "VQ_TOOLBAR_ID",
    "VQ_TOOLBAR_TITLE",
    "register_vq_stream_ui",
]
