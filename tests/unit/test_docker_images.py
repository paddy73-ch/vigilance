from datetime import datetime

from vigilance.discovery.exposure import docker_images, parse_exposure

NOW = datetime(2026, 12, 26, 12, 0, 0)
BASE = "@uid 0\\n@o openssh-server: /usr/sbin/sshd\\n".replace("\\n", "\n")


def out(*lines):
    return BASE + "\n".join(lines) + "\n"


def test_age_use_and_tags():
    e = parse_exposure(out(
        "@dockerok", "@dused ghcr.io/x/app:1.2", "@dused nginx",
        "@dimg ghcr.io/x/app\t1.2\tsha256:aaa\t2026-12-01 10:00:00 +0100 CET",
        "@dimg nginx\tlatest\tsha256:bbb\t2025-01-01 10:00:00 +0000 UTC",
        "@dimg old/tool\t3\tsha256:ccc\t2024-01-01 10:00:00 +0000 UTC",
        "@dimg <none>\t<none>\tsha256:ddd\t2026-12-20 10:00:00 +0000 UTC"))
    r = docker_images(e, NOW)
    by = {i["name"]: i for i in r["images"]}
    assert by["ghcr.io/x/app:1.2"]["used"] and not by["ghcr.io/x/app:1.2"]["old"]
    assert by["nginx:latest"]["used"] and by["nginx:latest"]["old"] and by["nginx:latest"]["unpinned"]
    assert not by["old/tool:3"]["used"] and by["old/tool:3"]["old"]
    assert by["(ohne Name)"]["unpinned"] is False
    assert r["old_used"] == 1 and r["unpinned_used"] == 1
    assert r["images"][0]["used"]  # used images come first


def test_no_docker_or_no_root():
    assert docker_images(parse_exposure(out()), NOW) is None
    assert docker_images(parse_exposure("@uid 1000\n@dockerok\n@o x: /usr/bin/x\n"), NOW) is None
