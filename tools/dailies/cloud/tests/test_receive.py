"""The camera receiver: FTP uploads land, go to Drive one at a time, and leave only once Drive's copy is proven."""

import ftplib
import io
import json
import threading
import time

import pytest

import dailies_cloud as dc


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("DAILIES_CLOUD_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture
def server(home, monkeypatch):
    """A receiver on a free loopback port whose Drive step is stubbed: `outcome[name]` says what Drive did."""
    outcome: dict[str, str] = {}
    sent: list[str] = []

    def fake_ingest(self, path):
        sent.append(path.name)
        drive = outcome.get(path.name, "verified")
        return {"safe_to_format": drive == "verified",
                "files": [{"path": f"a7v/{path.name}", "size": path.stat().st_size, "md5": "x", "drive": drive}]}

    monkeypatch.setattr(dc.Receiver, "ingest", fake_ingest)
    login = {"user": "camera", "password": "correct horse"}
    receiver = dc.Receiver(["a7v"], None, retry_s=0.2)
    threading.Thread(target=receiver.run, daemon=True).start()
    port = dc.free_port()
    srv = dc.make_ftp_server(receiver, login, "127.0.0.1", port, (dc.free_port(), dc.free_port()), 0)
    t = threading.Thread(target=srv.serve_forever, kwargs={"handle_exit": False}, daemon=True)
    t.start()
    yield {"port": port, "receiver": receiver, "outcome": outcome, "sent": sent, "login": login}
    srv.ioloop.call_later(0, srv.close_all)  # on the server's own loop, not from this thread
    t.join(5)
    receiver.stop()


def upload(port, login, name, data=b"x" * 1000, folder=None):
    ftp = ftplib.FTP()
    ftp.connect("127.0.0.1", port, timeout=5)
    ftp.login(login["user"], login["password"])
    if folder:
        ftp.mkd(folder)
        ftp.cwd(folder)
    ftp.storbinary(f"STOR {name}", io.BytesIO(data))
    ftp.quit()


def wait_for(cond, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_proven_upload_is_logged_and_removed(server):
    upload(server["port"], server["login"], "a7V_0126.MP4", folder="DCIM")
    r = server["receiver"]
    log = r.root / "received.jsonl"
    assert wait_for(lambda: log.exists())
    entry = json.loads(log.read_text().splitlines()[0])
    assert entry["name"] == "a7V_0126.MP4" and entry["drive_path"] == "a7v/a7V_0126.MP4"
    assert not any(p.is_file() for p in r.ready.rglob("*"))
    assert not any(p.is_file() for p in r.incoming.rglob("*"))


def test_same_name_twice_never_collides(server):
    server["outcome"]["a7V_0001.MP4"] = "failed"  # keep both around
    upload(server["port"], server["login"], "a7V_0001.MP4", b"one")
    upload(server["port"], server["login"], "a7V_0001.MP4", b"two")
    r = server["receiver"]
    assert wait_for(lambda: len([p for p in r.ready.rglob("a7V_0001.MP4")]) == 2)
    assert sorted(p.read_bytes() for p in r.ready.rglob("a7V_0001.MP4")) == [b"one", b"two"]


def test_failed_drive_copy_is_kept_and_retried(server):
    server["outcome"]["a7V_0002.MP4"] = "failed"
    upload(server["port"], server["login"], "a7V_0002.MP4")
    assert wait_for(lambda: server["sent"].count("a7V_0002.MP4") >= 2)  # retried
    server["outcome"]["a7V_0002.MP4"] = "verified"
    r = server["receiver"]
    assert wait_for(lambda: not any(p.is_file() for p in r.ready.rglob("*")))


def test_conflict_is_kept_aside_not_retried(server):
    server["outcome"]["a7V_0003.MP4"] = "conflict"
    upload(server["port"], server["login"], "a7V_0003.MP4")
    r = server["receiver"]
    assert wait_for(lambda: any(r.conflicts.rglob("a7V_0003.MP4")))
    time.sleep(0.5)
    assert server["sent"].count("a7V_0003.MP4") == 1


def test_wrong_password_is_refused(server):
    ftp = ftplib.FTP()
    ftp.connect("127.0.0.1", server["port"], timeout=5)
    with pytest.raises(ftplib.error_perm):
        ftp.login("camera", "nope")


def test_restart_requeues_finished_and_drops_partial(home):
    r = dc.Receiver(["a7v"], None)
    box = r.ready / "20261216T200000-abc123"
    box.mkdir()
    (box / "a7V_0009.MP4").write_bytes(b"done")
    (r.incoming / "half.MP4").write_bytes(b"ha")
    r.recover()
    assert r.queue == [box / "a7V_0009.MP4"]
    assert not (r.incoming / "half.MP4").exists()


def test_login_file(home):
    import subprocess
    import sys

    p = subprocess.run([sys.executable, str(dc.Path(dc.__file__)), "receive-login", "--password-stdin"],
                       input="long enough pw\n", capture_output=True, text=True,
                       env={**dc.os.environ, "DAILIES_CLOUD_HOME": str(home)})
    assert p.returncode == 0, p.stderr
    assert dc.read_receive_login() == {"user": "camera", "password": "long enough pw"}
    assert (dc.receive_login_path().stat().st_mode & 0o777) == 0o600
