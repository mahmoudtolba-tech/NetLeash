from netleash.textsafe import redact, term_safe, untrusted

from .stub_device import CANARY_COMMUNITY, CANARY_HASH, CANARY_PASSWORD, CANARY_SECRET, RUNNING_CONFIG


def test_redact_masks_every_canary():
    out = redact(RUNNING_CONFIG)
    for c in (CANARY_PASSWORD, CANARY_SECRET, CANARY_COMMUNITY, CANARY_HASH, "CANARYhash"):
        assert c not in out
    assert "hostname lab1" in out and "interface GigabitEthernet0/1" in out


def test_redact_other_forms():
    samples = [
        "set system root-authentication encrypted-password \"$6$abc$def\"",
        "  pre-shared-key cisco123",
        " key-string 7 0822455D0A16",
        "ntp authentication-key 1 md5 SECRETNTP",
        "snmp-server user u g v3 auth sha AUTHPW priv aes 128 PRIVPW",
        "neighbor 10.0.0.2 password BGPPW",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
    ]
    out = redact("\n".join(samples))
    for s in ("$6$abc", "cisco123", "0822455D0A16", "SECRETNTP", "AUTHPW", "PRIVPW", "BGPPW", "MIIabc"):
        assert s not in out


def test_untrusted_escapes_and_caps():
    env = untrusted("lab1:x", "ok\x1b]0;t\x07\x1b[2J\r‮Xé\n", cap=1000)
    assert env["untrusted"] is True and env["source"] == "lab1:x"
    t = env["text"]
    assert "\x1b" not in t and "\r" not in t and "‮" not in t and "\x07" not in t
    assert "\\x1b" in t and "\\xe2\\x80\\xae" in t and "\\xc3\\xa9" in t
    big = untrusted("s", "a" * 100, cap=10)
    assert big["truncated"] and len(big["text"]) == 10


def test_term_safe_is_the_one_terminal_escape():
    s = term_safe("\x1b]52;c;ZXZpbA==\x07[bold red]x[/] \x9b2J ⁦hidden⁩\rOVER")
    assert all(ord(c) < 0x7f and (c >= " " or c in "\n\t") for c in s)
    assert "\x9b" not in s and "\r" not in s
    assert term_safe("a" * 50, cap=10).endswith("...[truncated]")


def test_redact_ssh_public_keys():
    body = "AAAAC3NzaC1lZDI1NTE5AAAAIKEYBODYforTESTSonly0123456789"
    lines = [
        f'set system login user ops authentication ssh-ed25519 "{body} ops@host"',
        f"ssh-rsa {body}== comment",
        f"ecdsa-sha2-nistp256 {body}",
        f"ip ssh pubkey-chain username x key-hash ssh-rsa {body}",
    ]
    out = redact("\n".join(lines))
    assert body not in out and out.count("<redacted>") >= 4
    assert "ssh-ed25519" in out  # the key type stays visible


def test_redact_ios_key_string_block():
    cfg = "\n".join([
        "ip ssh pubkey-chain",
        "  username ops",
        "   key-string",
        "    AAAAB3NzaC1yc2EAAAADAQABAAABAQC7KEYMATERIALline1",
        "    KEYMATERIALline2xyz",
        "    exit",
        "  quit",
        "hostname lab1",
    ])
    out = redact(cfg)
    assert "KEYMATERIAL" not in out and "AAAAB3" not in out
    assert "exit" in out and "hostname lab1" in out
