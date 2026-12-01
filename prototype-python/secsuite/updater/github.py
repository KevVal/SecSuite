"""Publication des mises à jour sur GitHub Releases (côté AUTEUR), via l'API REST (urllib, sans dépendance ni
`gh`). Crée/réutilise une release taguée `v<version>` et y téléverse le manifeste signé et l'exécutable.

Les installations tirent ensuite depuis `https://github.com/<repo>/releases/latest/download/...` (URL figée dans
settings.py, embarquée dans l'app distribuée). Le JETON d'accès reste côté auteur (jamais dans l'app distribuée).
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Callable

_API = "https://api.github.com"
_UPLOADS = "https://uploads.github.com"
_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "SecuritySuiteAIO-deploy/1.0"}


class GitHubError(Exception):
    pass


# http(method, url, token, data=None, content_type=None) -> (status:int, parsed) ; injectable pour les tests.
Http = Callable[..., "tuple[int, object]"]


def _http(method: str, url: str, token: str, data: bytes | None = None, content_type: str | None = None):
    headers = dict(_HEADERS)
    headers["Authorization"] = f"Bearer {token}"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    except OSError as exc:
        raise GitHubError(f"Réseau indisponible : {exc}") from exc
    parsed: object = raw
    if raw[:1] in (b"{", b"["):
        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            parsed = raw
    return status, parsed


def release_tag(version: str) -> str:
    return f"v{version}"


def _get_release(repo: str, tag: str, token: str, http: Http) -> dict | None:
    status, body = http("GET", f"{_API}/repos/{repo}/releases/tags/{tag}", token)
    if status == 200 and isinstance(body, dict):
        return body
    return None


def _create_release(repo: str, tag: str, token: str, name: str, notes: str, http: Http) -> dict:
    payload = json.dumps({"tag_name": tag, "name": name, "body": notes or "", "draft": False,
                          "prerelease": False, "make_latest": "true"}).encode("utf-8")
    status, body = http("POST", f"{_API}/repos/{repo}/releases", token, payload, "application/json")
    if status not in (200, 201) or not isinstance(body, dict) or "id" not in body:
        raise GitHubError(f"Création de la release échouée (HTTP {status}) : {_msg(body)}")
    return body


def _delete_existing_asset(repo: str, release: dict, name: str, token: str, http: Http) -> None:
    for asset in release.get("assets", []) or []:
        if asset.get("name") == name and "id" in asset:
            http("DELETE", f"{_API}/repos/{repo}/releases/assets/{asset['id']}", token)


def _upload_asset(repo: str, release_id, name: str, path: Path, token: str, content_type: str, http: Http) -> str:
    data = Path(path).read_bytes()
    url = f"{_UPLOADS}/repos/{repo}/releases/{release_id}/assets?name={name}"
    status, body = http("POST", url, token, data, content_type)
    if status not in (200, 201) or not isinstance(body, dict):
        raise GitHubError(f"Téléversement de « {name} » échoué (HTTP {status}) : {_msg(body)}")
    return str(body.get("browser_download_url", ""))


def _msg(body) -> str:
    if isinstance(body, dict):
        return str(body.get("message") or body)
    return str(body)[:200]


def publish(repo: str, token: str, version: str, manifest_path: str | Path, exe_path: str | Path,
            notes: str = "", extra_assets: "list[str | Path] | None" = None, http: Http | None = None) -> str:
    """Publie la mise à jour sur GitHub Releases. Renvoie l'URL de la release. Réutilise la release du tag si elle
    existe, remplace les assets de même nom. `extra_assets` = fichiers en plus (ex. l'installeur pour la première
    installation)."""
    if "/" not in repo:
        raise GitHubError("Dépôt GitHub invalide (format attendu : utilisateur/repo).")
    if not token:
        raise GitHubError("Jeton d'accès GitHub manquant.")
    http = http or _http
    tag = release_tag(version)
    release = _get_release(repo, tag, token, http) or _create_release(repo, tag, token, f"SecSuite {version}",
                                                                      notes, http)
    assets = [(Path(exe_path), "application/octet-stream"), (Path(manifest_path), "application/json")]
    assets += [(Path(p), "application/octet-stream") for p in (extra_assets or []) if Path(p).is_file()]
    for path, ctype in assets:
        _delete_existing_asset(repo, release, path.name, token, http)
        _upload_asset(repo, release["id"], path.name, path, token, ctype, http)
    return str(release.get("html_url", f"https://github.com/{repo}/releases/tag/{tag}"))
