"""The suite never uses the mail server, bot or webhook of the machine it runs on."""
import pathlib
import runpy


def test_local_env_file_is_not_used(tmp_path):
    # Copied next to a .env like the one of a real installation.
    names = ("SMTP_HOST", "SMTP_FROM", "TELEGRAM_BOT_TOKEN", "ALERT_WEBHOOK_URL")
    (tmp_path / ".env").write_text("".join(f"{n}=real\n" for n in names))
    source = pathlib.Path(__file__).parents[1] / "app" / "config.py"
    copy = tmp_path / "config.py"
    copy.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    config = runpy.run_path(str(copy))
    assert [config[n] for n in names] == [""] * len(names)
