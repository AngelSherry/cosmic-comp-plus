"""Synthetic DRM clients; never open a device or change VTs."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch, mock_open


guard = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           "integration/system/usr/local/libexec/cosmic-nvidia-resume-guard"))
parse = guard["client_state"]
BadTable = guard["ClientTableError"]
HEADER = b"%20s %5s %3s master a %5s %10s %64s %20s\n" % (
    b"command", b"tgid", b"dev", b"uid", b"magic", b"name", b"id"
)


def row(comm=b"systemd-logind", master=b"y", dev=1, uid=0, name=b"<unset>"):
    return b"%20s %5d %3d   %s    y %5d %10u %64s %20d\n" % (
        comm, 1000001, dev, master, uid, 0, name, 123
    )


class ClientTableTests(unittest.TestCase):
    def test_spaced_render_client_does_not_break_primary_check(self):
        extra = row(b"Guard probe", b"n", 128, 1000, b"Example renderer")
        for body in (extra + row(), row() + extra):
            self.assertEqual(parse(HEADER + body, 1), dict(master=True, logind=True))

    def test_master_can_have_a_spaced_command(self):
        body = row(master=b"n") + row(b"Example client", uid=1000)
        self.assertEqual(parse(HEADER + body, 1), dict(master=True, logind=True))

    def test_command_bytes_do_not_shift_the_numeric_fields(self):
        for comm in (b"client 1 2 n y 0", b"abc\xff\tdef", b" two words ", "繪圖 客戶".encode()):
            with self.subTest(comm=comm):
                self.assertEqual(parse(HEADER + row(comm, uid=1000), 1),
                                 dict(master=True, logind=False))

    def test_detects_real_loss_with_extra_clients(self):
        body = row(master=b"n", dev=2) + row(b"App renderer", b"n", 129, 1000)
        self.assertEqual(parse(HEADER + body, 2), dict(master=False, logind=True))

    def test_render_node_or_user_name_cannot_imply_logind(self):
        body = row(dev=129, master=b"n") + row(dev=2, master=b"n", uid=1000)
        self.assertEqual(parse(HEADER + body, 2), dict(master=False, logind=False))

    def test_legacy_columns(self):
        for pid in ("pid", "tgid"):
            text = f"command {pid} dev master a uid\nExample app 45 1 y y 1000\n"
            self.assertEqual(parse(text, 1), dict(master=True, logind=False))

    def test_no_guess_when_header_or_any_row_is_malformed(self):
        for bad in (b"", HEADER, HEADER.replace(b"master", b"wrong") + row(),
                    HEADER + row(dev=128), HEADER + row(master=b"?"),
                    HEADER + row(master=b"n") + b"broken row\n",
                    HEADER + row().rsplit(None, 1)[0], HEADER + row() + row(master=b"?")):
            with self.assertRaises(BadTable):
                parse(bad, 1)

    def test_short_transient_is_retried_once(self):
        with patch.object(Path, "read_bytes", side_effect=[HEADER, HEADER + row()]) as read, \
                patch("time.sleep") as wait:
            self.assertTrue(guard["card_state"](Path("card1"))["master"])
            self.assertEqual(read.call_count, 2)
            wait.assert_called_once()

    def test_persistent_error_is_bounded_and_omits_client_names(self):
        with patch.object(Path, "read_bytes", return_value=HEADER + b"private name\n") as read, \
                patch("time.sleep"), self.assertRaises(BadTable) as error:
            guard["card_state"](Path("card1"))
        self.assertEqual(read.call_count, 2)
        self.assertIn("card1", str(error.exception))
        self.assertNotIn("private", str(error.exception))

    def test_unknown_post_repair_state_never_switches_vt(self):
        state = dict(session="s", vt=1, uid=1000, pid=42, cards={
            "card1": dict(vendor="0x1002", master=True, logind=True),
            "card2": dict(vendor="0x10de", master=False, logind=True),
        })
        spare = Mock()
        command = Mock()
        hooks = dict(snapshot=Mock(side_effect=[state] * 4 + [BadTable("unknown")]),
                     restore_logind_master=Mock(return_value=True),
                     spare_vt=spare, cmd=command, log=Mock())
        with patch.dict(guard["main"].__globals__, hooks), \
                patch("builtins.open", mock_open()), patch("fcntl.flock"), \
                patch("os.geteuid", return_value=0), patch("time.sleep"), \
                self.assertRaises(BadTable):
            guard["main"]()
        spare.assert_not_called()
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
