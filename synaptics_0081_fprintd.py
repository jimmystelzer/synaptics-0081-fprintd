#!/usr/bin/env python3
"""
Daemon D-Bus compatível com fprintd (net.reactivated.Fprint) para o leitor biométrico
Synaptics 06cb:0081 (Lenovo Yoga 520-14IKB).

Compatível com pam_fprintd.so, fprintd-enroll, fprintd-verify, fprintd-list,
fprintd-delete, KDE Plasma (Configurações -> Usuários / kscreenlocker / plasmalogin) e sudo.
"""

import logging
import pwd
import signal
import sys
import threading
from typing import Optional

from gi.repository import Gio, GLib

from synaptics_0081_core import Synaptics0081Engine, VALID_FINGERS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
LOG = logging.getLogger("synaptics_0081_fprintd")

BUS_NAME = "net.reactivated.Fprint"
MANAGER_PATH = "/net/reactivated/Fprint/Manager"
DEVICE_PATH = "/net/reactivated/Fprint/Device/0"
MANAGER_IFACE = "net.reactivated.Fprint.Manager"
DEVICE_IFACE = "net.reactivated.Fprint.Device"
PROPS_IFACE = "org.freedesktop.DBus.Properties"

MANAGER_XML = """
<node>
  <interface name="net.reactivated.Fprint.Manager">
    <method name="GetDevices">
      <arg name="devices" type="ao" direction="out"/>
    </method>
    <method name="GetDefaultDevice">
      <arg name="device" type="o" direction="out"/>
    </method>
  </interface>
</node>
"""

DEVICE_XML = """
<node>
  <interface name="net.reactivated.Fprint.Device">
    <method name="ListEnrolledFingers">
      <arg name="username" type="s" direction="in"/>
      <arg name="enrolled_fingers" type="as" direction="out"/>
    </method>
    <method name="DeleteEnrolledFingers">
      <arg name="username" type="s" direction="in"/>
    </method>
    <method name="DeleteEnrolledFingers2"/>
    <method name="DeleteEnrolledFinger">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="Claim">
      <arg name="username" type="s" direction="in"/>
    </method>
    <method name="Release"/>
    <method name="VerifyStart">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="VerifyStop"/>
    <method name="EnrollStart">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="EnrollStop"/>

    <signal name="VerifyFingerSelected">
      <arg name="finger_name" type="s"/>
    </signal>
    <signal name="VerifyFingerMatched">
      <arg name="finger_name" type="s"/>
    </signal>
    <signal name="VerifyStatus">
      <arg name="result" type="s"/>
      <arg name="done" type="b"/>
    </signal>
    <signal name="EnrollStatus">
      <arg name="result" type="s"/>
      <arg name="done" type="b"/>
    </signal>

    <property name="name" type="s" access="read"/>
    <property name="num-enroll-stages" type="i" access="read"/>
    <property name="scan-type" type="s" access="read"/>
    <property name="finger-present" type="b" access="read"/>
    <property name="finger-needed" type="b" access="read"/>
  </interface>
</node>
"""


class FprintdService:
    def __init__(self) -> None:
        self.engine = Synaptics0081Engine()
        self.conn: Optional[Gio.DBusConnection] = None
        self.claimed_by: Optional[str] = None
        self.claimed_user: Optional[str] = None
        self.finger_needed: bool = False
        self.finger_present: bool = False
        self._op_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()

    # --- Helpers D-Bus / Autorização ---

    def _get_caller_uid(self, sender: str) -> int:
        assert self.conn is not None
        res = self.conn.call_sync(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixUser",
            GLib.Variant("(s)", (sender,)),
            GLib.VariantType("(u)"),
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        return int(res.unpack()[0])

    def _resolve_and_authorize_user(self, sender: str, username: str) -> str:
        uid = self._get_caller_uid(sender)
        caller_name = pwd.getpwuid(uid).pw_name
        target = username if username else caller_name
        if uid != 0 and target != caller_name:
            raise PermissionError(f"Usuário {caller_name} não autorizado a acessar biometrias de {target}")
        # Garante que o usuário alvo existe no sistema
        try:
            pwd.getpwnam(target)
        except KeyError as exc:
            raise ValueError(f"Usuário inexistente: {target}") from exc
        return target

    def _emit_signal(self, signal_name: str, variant: GLib.Variant) -> None:
        if self.conn is None:
            return
        self.conn.emit_signal(None, DEVICE_PATH, DEVICE_IFACE, signal_name, variant)

    def _set_finger_state_threadsafe(self, needed: bool, present: bool) -> None:
        def _update() -> bool:
            changed = {}
            if self.finger_needed != needed:
                self.finger_needed = needed
                changed["finger-needed"] = GLib.Variant("b", needed)
            if self.finger_present != present:
                self.finger_present = present
                changed["finger-present"] = GLib.Variant("b", present)
            if changed and self.conn is not None:
                self.conn.emit_signal(
                    None,
                    DEVICE_PATH,
                    PROPS_IFACE,
                    "PropertiesChanged",
                    GLib.Variant("(sa{sv}as)", (DEVICE_IFACE, changed, [])),
                )
            return False

        GLib.idle_add(_update)

    def _stop_active_op(self) -> None:
        t = self._op_thread
        if t is not None and t.is_alive():
            self._stop_event.set()
            t.join(timeout=6.0)
        self._op_thread = None
        self._stop_event.clear()

    def _on_name_owner_changed(self, _conn, _sender, _path, _iface, _signal, params) -> None:
        name, old_owner, new_owner = params.unpack()
        if old_owner and not new_owner:
            with self._state_lock:
                if self.claimed_by in (name, old_owner):
                    LOG.info("Cliente %s desconectou sem Release(); liberando dispositivo.", self.claimed_by)
                    self._stop_active_op()
                    self.claimed_by = None
                    self.claimed_user = None
                    self._set_finger_state_threadsafe(False, False)

    # --- Handlers do Manager ---

    def _handle_manager_call(self, _conn, _sender, _path, _iface, method, _params, invocation) -> None:
        try:
            if method == "GetDevices":
                devs = [DEVICE_PATH] if self.engine.is_device_present() else []
                invocation.return_value(GLib.Variant("(ao)", (devs,)))
            elif method == "GetDefaultDevice":
                if not self.engine.is_device_present():
                    invocation.return_dbus_error(
                        "net.reactivated.Fprint.Error.NoSuchDevice",
                        "Leitor biométrico Synaptics 06cb:0081 não encontrado",
                    )
                    return
                invocation.return_value(GLib.Variant("(o)", (DEVICE_PATH,)))
            else:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", f"Método desconhecido: {method}")
        except Exception as exc:
            LOG.exception("Erro em Manager.%s: %s", method, exc)
            invocation.return_dbus_error("net.reactivated.Fprint.Error.Internal", str(exc))

    # --- Handlers do Device ---

    def _handle_device_call(self, _conn, sender, _path, _iface, method, params, invocation) -> None:
        try:
            if method == "ListEnrolledFingers":
                (username,) = params.unpack()
                target = self._resolve_and_authorize_user(sender, username)
                fingers = self.engine.list_enrolled(target)
                if not fingers:
                    invocation.return_dbus_error(
                        "net.reactivated.Fprint.Error.NoEnrolledPrints",
                        f"Nenhuma digital cadastrada para {target}",
                    )
                    return
                invocation.return_value(GLib.Variant("(as)", (fingers,)))

            elif method == "DeleteEnrolledFingers":
                (username,) = params.unpack()
                target = self._resolve_and_authorize_user(sender, username)
                self.engine.delete_all_fingers(target)
                LOG.info("DeleteEnrolledFingers(%s) concluído.", target)
                invocation.return_value(None)

            elif method == "DeleteEnrolledFingers2":
                with self._state_lock:
                    if self.claimed_by != sender or not self.claimed_user:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Dispositivo não reivindicado")
                        return
                    target = self.claimed_user
                self.engine.delete_all_fingers(target)
                LOG.info("DeleteEnrolledFingers2(%s) concluído.", target)
                invocation.return_value(None)

            elif method == "DeleteEnrolledFinger":
                (finger_name,) = params.unpack()
                with self._state_lock:
                    if self.claimed_by != sender or not self.claimed_user:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Dispositivo não reivindicado")
                        return
                    target = self.claimed_user
                if finger_name not in VALID_FINGERS:
                    invocation.return_dbus_error("net.reactivated.Fprint.Error.InvalidFingername", f"Dedo inválido: {finger_name}")
                    return
                if not self.engine.delete_finger(target, finger_name):
                    invocation.return_dbus_error("net.reactivated.Fprint.Error.NoEnrolledPrints", f"Digital {finger_name} não encontrada")
                    return
                LOG.info("DeleteEnrolledFinger(%s, %s) concluído.", target, finger_name)
                invocation.return_value(None)

            elif method == "Claim":
                (username,) = params.unpack()
                target = self._resolve_and_authorize_user(sender, username)
                with self._state_lock:
                    if self.claimed_by is not None and self.claimed_by != sender:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.AlreadyInUse", "Dispositivo já está em uso")
                        return
                    self.claimed_by = sender
                    self.claimed_user = target
                LOG.info("Claim(%s) por %s", target, sender)
                invocation.return_value(None)

            elif method == "Release":
                with self._state_lock:
                    if self.claimed_by != sender:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Dispositivo não pertence ao chamador")
                        return
                    self._stop_active_op()
                    self.claimed_by = None
                    self.claimed_user = None
                    self._set_finger_state_threadsafe(False, False)
                LOG.info("Release() por %s", sender)
                invocation.return_value(None)

            elif method == "EnrollStart":
                (finger_name,) = params.unpack()
                if finger_name not in VALID_FINGERS:
                    invocation.return_dbus_error("net.reactivated.Fprint.Error.InvalidFingername", f"Dedo inválido: {finger_name}")
                    return
                with self._state_lock:
                    if self.claimed_by != sender or not self.claimed_user:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Chame Claim() primeiro")
                        return
                    if self._op_thread is not None and self._op_thread.is_alive():
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.AlreadyInUse", "Operação já em andamento")
                        return
                    target = self.claimed_user
                    self._stop_event.clear()

                    def _on_status(res: str, done: bool) -> None:
                        GLib.idle_add(lambda: (self._emit_signal("EnrollStatus", GLib.Variant("(sb)", (res, done))), False)[1])

                    self._op_thread = threading.Thread(
                        target=self.engine.run_enroll,
                        args=(target, finger_name, self._stop_event, _on_status, self._set_finger_state_threadsafe),
                        daemon=True,
                    )
                    self._op_thread.start()
                LOG.info("EnrollStart(%s, %s)", target, finger_name)
                invocation.return_value(None)

            elif method == "EnrollStop":
                with self._state_lock:
                    if self.claimed_by != sender:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Dispositivo não reivindicado")
                        return
                    self._stop_active_op()
                LOG.info("EnrollStop()")
                invocation.return_value(None)

            elif method == "VerifyStart":
                (finger_name,) = params.unpack()
                if finger_name != "any" and finger_name not in VALID_FINGERS:
                    invocation.return_dbus_error("net.reactivated.Fprint.Error.InvalidFingername", f"Dedo inválido: {finger_name}")
                    return
                with self._state_lock:
                    if self.claimed_by != sender or not self.claimed_user:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Chame Claim() primeiro")
                        return
                    target = self.claimed_user
                    enrolled = self.engine.list_enrolled(target)
                    if not enrolled or (finger_name != "any" and finger_name not in enrolled):
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.NoEnrolledPrints", "Nenhuma digital cadastrada")
                        return
                    if self._op_thread is not None and self._op_thread.is_alive():
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.AlreadyInUse", "Operação já em andamento")
                        return
                    self._stop_event.clear()

                    def _on_ready(selected_finger: str) -> None:
                        GLib.idle_add(lambda: (self._emit_signal("VerifyFingerSelected", GLib.Variant("(s)", (selected_finger,))), False)[1])

                    def _on_status(res: str, done: bool) -> None:
                        GLib.idle_add(lambda: (self._emit_signal("VerifyStatus", GLib.Variant("(sb)", (res, done))), False)[1])

                    def _on_matched(matched_finger: str) -> None:
                        GLib.idle_add(lambda: (self._emit_signal("VerifyFingerMatched", GLib.Variant("(s)", (matched_finger,))), False)[1])

                    self._op_thread = threading.Thread(
                        target=self.engine.run_verify,
                        args=(target, finger_name, self._stop_event, _on_status, _on_matched, self._set_finger_state_threadsafe, _on_ready),
                        daemon=True,
                    )
                    self._op_thread.start()
                LOG.info("VerifyStart(%s, %s)", target, finger_name)
                invocation.return_value(None)

            elif method == "VerifyStop":
                with self._state_lock:
                    if self.claimed_by != sender:
                        invocation.return_dbus_error("net.reactivated.Fprint.Error.ClaimDevice", "Dispositivo não reivindicado")
                        return
                    self._stop_active_op()
                LOG.info("VerifyStop()")
                invocation.return_value(None)

            else:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", f"Método desconhecido: {method}")

        except PermissionError as exc:
            invocation.return_dbus_error("net.reactivated.Fprint.Error.PermissionDenied", str(exc))
        except Exception as exc:
            LOG.exception("Erro em Device.%s: %s", method, exc)
            invocation.return_dbus_error("net.reactivated.Fprint.Error.Internal", str(exc))

    def _handle_device_get_prop(self, _conn, _sender, _path, _iface, prop_name) -> GLib.Variant:
        if prop_name == "name":
            return GLib.Variant("s", "Synaptics 06cb:0081 (Yoga 520)")
        if prop_name == "num-enroll-stages":
            return GLib.Variant("i", self.engine.ENROLL_STAGES)
        if prop_name == "scan-type":
            return GLib.Variant("s", "press")
        if prop_name == "finger-present":
            return GLib.Variant("b", self.finger_present)
        if prop_name == "finger-needed":
            return GLib.Variant("b", self.finger_needed)
        raise RuntimeError(f"Propriedade desconhecida: {prop_name}")

    # --- Inicialização do serviço no System Bus ---

    def _on_bus_acquired(self, conn: Gio.DBusConnection, _name: str) -> None:
        self.conn = conn
        mgr_info = Gio.DBusNodeInfo.new_for_xml(MANAGER_XML).interfaces[0]
        dev_info = Gio.DBusNodeInfo.new_for_xml(DEVICE_XML).interfaces[0]

        conn.register_object(MANAGER_PATH, mgr_info, self._handle_manager_call, None, None)
        conn.register_object(DEVICE_PATH, dev_info, self._handle_device_call, self._handle_device_get_prop, None)

        conn.signal_subscribe(
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus",
            None,
            Gio.DBusSignalFlags.NONE,
            self._on_name_owner_changed,
        )
        LOG.info("Objetos D-Bus registrados em %s e %s", MANAGER_PATH, DEVICE_PATH)

    def _on_name_acquired(self, _conn: Gio.DBusConnection, name: str) -> None:
        LOG.info("Serviço D-Bus ativo no barramento de sistema: %s", name)

    def _on_name_lost(self, _conn: Gio.DBusConnection, name: str) -> None:
        LOG.error("Nome D-Bus perdido ou não obtido: %s", name)
        sys.exit(1)

    def run(self) -> None:
        loop = GLib.MainLoop()

        def _quit(_sig, _frame):
            LOG.info("Encerrando daemon synaptics-0081-fprintd...")
            with self._state_lock:
                self._stop_active_op()
            loop.quit()

        signal.signal(signal.SIGTERM, _quit)
        signal.signal(signal.SIGINT, _quit)

        Gio.bus_own_name(
            Gio.BusType.SYSTEM,
            BUS_NAME,
            Gio.BusNameOwnerFlags.NONE,
            self._on_bus_acquired,
            self._on_name_acquired,
            self._on_name_lost,
        )
        loop.run()


if __name__ == "__main__":
    FprintdService().run()
