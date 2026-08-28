from src.core.security.memory_guard import MemoryGuard
from src.core.security.side_channel_protection import SideChannelProtection


def test_protected_buffer_wipe():
    guard = MemoryGuard()
    buffer = guard.protect("very-secret")
    assert buffer.read() == b"very-secret"
    guard.wipe_all()
    assert buffer.wiped


def test_constant_time_compare_api():
    assert SideChannelProtection.compare_bytes(b"same", b"same")
    assert not SideChannelProtection.compare_bytes(b"same", b"diff")
    assert SideChannelProtection.compare_text("token", "token")
