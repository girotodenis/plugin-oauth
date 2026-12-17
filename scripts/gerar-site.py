#!/usr/bin/env python3
"""Gera o site GitHub Pages de um plugin do NexusMod.

Lê plugin.properties, copia o JAR para releases/<id>-<version>.jar e
gera index.html, plugin.xml e SHA256SUMS.txt.
"""

import argparse
import hashlib
import html
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
ID_RE = re.compile(r"^[a-z0-9._-]+$")
CLASS_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$")


def load_properties(path: Path) -> dict:
    props = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        props[key.strip()] = value.strip()
    return props


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Gera o site GitHub Pages de um plugin.")
    parser.add_argument("--jar", required=True, help="Caminho do JAR compilado")
    parser.add_argument("--properties", default="src/main/resources/plugin.properties")
    parser.add_argument("--output", default="site", help="Diretório de saída do site")
    parser.add_argument("--version", default=None, help="Versão esperada (opcional)")
    parser.add_argument("--min-app-version", default=None,
                        help="Versão mínima do NexusMod (padrão: plugin.minAppVersion ou 0.0.0)")
    parser.add_argument("--notes", default="", help="Notas da versão (opcional)")
    args = parser.parse_args()

    jar_path = Path(args.jar)
    if not jar_path.is_file():
        raise SystemExit(f"JAR não encontrado: {jar_path}")

    props_path = Path(args.properties)
    if not props_path.is_file():
        raise SystemExit(f"plugin.properties não encontrado: {props_path}")

    props = load_properties(props_path)
    plugin_id = props.get("plugin.id", "")
    version = props.get("plugin.version", "")
    description = props.get("plugin.description", "")
    provider = props.get("plugin.provider", "")
    plugin_class = props.get("plugin.class", "")
    homepage = props.get("plugin.homepage", "")
    min_app_version = args.min_app_version or props.get("plugin.minAppVersion", "0.0.0") or "0.0.0"
    name = props.get("plugin.name", plugin_id)

    if not ID_RE.match(plugin_id):
        raise SystemExit(f"plugin.id inválido: {plugin_id!r}")
    if not SEMVER_RE.match(version):
        raise SystemExit(f"plugin.version inválida (SemVer): {version!r}")
    if not SEMVER_RE.match(min_app_version):
        raise SystemExit(f"minAppVersion inválida (SemVer): {min_app_version!r}")
    if args.version and args.version != version:
        raise SystemExit(f"Versão esperada {args.version} difere de plugin.version {version}")
    if not plugin_class or not CLASS_RE.match(plugin_class):
        raise SystemExit(f"plugin.class inválido: {plugin_class!r}")
    if homepage and not homepage.startswith("https://"):
        raise SystemExit("plugin.homepage deve usar https://")

    homepage = homepage.rstrip("/") + "/" if homepage else ""
    output = Path(args.output)
    releases_dir = output / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)

    asset_name = f"{plugin_id}-{version}.jar"
    asset_path = releases_dir / asset_name
    shutil.copy2(jar_path, asset_path)

    checksum = sha256_of(asset_path)
    size = asset_path.stat().st_size
    download_url = f"{homepage}releases/{asset_name}" if homepage else f"releases/{asset_name}"
    published_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    plugin_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<plugin id="{html.escape(plugin_id, quote=True)}" homepage="{html.escape(homepage, quote=True)}">
  <name>{html.escape(name)}</name>
  <version>{html.escape(version)}</version>
  <description>{html.escape(description)}</description>
  <provider>{html.escape(provider)}</provider>
  <pluginClass>{html.escape(plugin_class)}</pluginClass>
  <release version="{html.escape(version, quote=True)}" publishedAt="{published_at}">
    <downloadUrl>{html.escape(download_url)}</downloadUrl>
    <sha256>{checksum}</sha256>
    <sizeBytes>{size}</sizeBytes>
    <minAppVersion>{html.escape(min_app_version)}</minAppVersion>
    <notes>{html.escape(args.notes)}</notes>
  </release>
</plugin>
"""
    (output / "plugin.xml").write_text(plugin_xml, encoding="utf-8")
    (output / "SHA256SUMS.txt").write_text(f"{checksum}  releases/{asset_name}\n", encoding="utf-8")

    index_html = f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <title>{html.escape(name)} {html.escape(version)}</title>
</head>
<body>
  <h1>{html.escape(name)}</h1>
  <p>{html.escape(description)}</p>
  <dl>
    <dt>ID</dt><dd><code>{html.escape(plugin_id)}</code></dd>
    <dt>Versão</dt><dd>{html.escape(version)}</dd>
    <dt>Fornecedor</dt><dd>{html.escape(provider)}</dd>
    <dt>SHA-256</dt><dd><code>{checksum}</code></dd>
    <dt>Tamanho</dt><dd>{size} bytes</dd>
  </dl>
  <p><a href="releases/{html.escape(asset_name, quote=True)}">Baixar JAR</a></p>
  <p>Metadados: <a href="plugin.xml">plugin.xml</a> ·
     Checksums: <a href="SHA256SUMS.txt">SHA256SUMS.txt</a></p>
</body>
</html>
"""
    (output / "index.html").write_text(index_html, encoding="utf-8")

    print(f"Site gerado em {output}")
    print(f"  plugin.id={plugin_id} plugin.version={version}")
    print(f"  releases/{asset_name} size={size} sha256={checksum}")
    print(f"  downloadUrl={download_url}")
    print(f"  minAppVersion={min_app_version}")


if __name__ == "__main__":
    main()
