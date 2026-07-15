#!/usr/bin/env python3
"""Validador fail-closed del repositorio público de despliegue."""

from __future__ import annotations

import argparse
import datetime
import email.utils
import json
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from PIL import Image, UnidentifiedImageError


INFRA_FILES = {
    ".github/workflows/validate-deploy.yml",
    ".gitignore",
    "README.md",
    "requirements-ci.txt",
    "tests/test_validate_deploy.py",
    "tests/__init__.py",
    "tools/validate_deploy.py",
}
REQUIRED_SITE = {
    "index.html", "_headers", "ads.txt", "robots.txt", "rss.xml", "sitemap.xml", "sitemap-news.xml",
    "estaticos/estilos.css", "estaticos/logo.svg",
    "paginas/contacto.html", "paginas/politica-editorial.html", "paginas/privacidad.html",
    "paginas/quienes-somos.html",
    "categoria/actualidad/index.html", "categoria/cultura/index.html", "categoria/deportes/index.html",
    "categoria/economia/index.html", "categoria/salud/index.html", "categoria/tecnologia/index.html",
}
CATEGORIES = {"actualidad", "cultura", "deportes", "economia", "salud", "tecnologia"}
PAGES = {"contacto", "politica-editorial", "privacidad", "quienes-somos"}
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
SITE_PATTERNS = (
    re.compile(rf"articulos/{SLUG}\.html\Z"),
    re.compile(rf"imagenes/{SLUG}-hero\.jpg\Z"),
)
MAX_REPO_FILES = 90
MAX_SITE_FILES = 80
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_PATH_LENGTH = 180
MAX_DEPTH = 5
ALLOWED_EXTERNAL_HOSTS = {"rxnoticias.com", "fonts.googleapis.com", "fonts.gstatic.com"}
PRIVATE_PATH = re.compile(
    r"(?i)(?:[A-Z]:[\\/](?:Users|Documents and Settings)[\\/]|/ho"
    r"me/[^/\s]+/|App"
    r"Data[\\/])"
)
CREDENTIAL_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:password|api[_-]?key|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{12,}"),
)
ALLOWED_HTML_TAGS = {
    "a", "article", "aside", "blockquote", "body", "div", "em", "figcaption", "figure", "footer",
    "h1", "h2", "h3", "head", "header", "html", "img", "li", "link", "main", "meta", "nav",
    "ol", "p", "script", "section", "span", "strong", "title", "ul",
}
HTML_ATTRS_BY_TAG = {
    "a": {"aria-label", "class", "data-cat", "href"},
    "article": {"class"}, "aside": {"class"}, "blockquote": set(), "body": {"data-categoria"},
    "div": {"aria-hidden", "class"}, "em": set(), "figcaption": set(), "figure": {"class"},
    "footer": set(), "h1": set(), "h2": {"class"}, "h3": set(), "head": set(), "header": set(),
    "html": {"lang"}, "img": {"alt", "height", "loading", "src", "width"}, "li": set(),
    "link": {"crossorigin", "href", "rel", "type"}, "main": set(),
    "meta": {"charset", "content", "name", "property"}, "nav": {"aria-label", "class"},
    "ol": set(), "p": {"class"}, "script": {"type"}, "section": {"class"}, "span": {"class"},
    "strong": set(), "title": set(), "ul": {"class"},
}
URL_ATTRS = {"href", "src"}
SVG_TAGS = {"svg", "rect", "text"}
SVG_ATTRS = {
    "xmlns", "viewBox", "width", "height", "rx", "fill", "x", "y", "font-family", "font-size",
    "font-weight", "text-anchor",
}
CSP_DIRECTIVES = {
    "default-src": ("'self'",),
    "style-src": ("'self'", "https://fonts.googleapis.com"),
    "font-src": ("https://fonts.gstatic.com",),
    "img-src": ("'self'", "data:"),
    "script-src": ("'none'",),
    "object-src": ("'none'",),
    "base-uri": ("'self'",),
    "frame-ancestors": ("'none'",),
    "form-action": ("'self'",),
    "upgrade-insecure-requests": (),
}


class DeployValidationError(RuntimeError):
    pass


def _is_reparse(path: Path) -> bool:
    info = path.lstat()
    attrs = getattr(info, "st_file_attributes", 0)
    return path.is_symlink() or bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _walk(root: Path) -> list[Path]:
    files: list[Path] = []
    stack = [root]
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                path = Path(entry.path)
                if directory == root and entry.name == ".git":
                    continue
                if _is_reparse(path):
                    raise DeployValidationError(f"symlink o reparse point no permitido: {path.relative_to(root).as_posix()}")
                if entry.is_dir(follow_symlinks=False):
                    stack.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
                else:
                    raise DeployValidationError(f"tipo de archivo no permitido: {path.relative_to(root).as_posix()}")
    return sorted(files)


def _is_site_path_allowed(relative: str) -> bool:
    if relative in REQUIRED_SITE:
        return True
    if relative in {"estaticos/estilos.css", "estaticos/logo.svg"}:
        return True
    if relative.startswith("paginas/") and relative.endswith(".html"):
        return relative[8:-5] in PAGES
    if relative.startswith("categoria/") and relative.endswith("/index.html"):
        return relative[10:-11] in CATEGORIES
    return any(pattern.fullmatch(relative) for pattern in SITE_PATTERNS)


def _scan_sensitive(payload: bytes, relative: str) -> None:
    text = payload.decode("latin-1", errors="ignore")
    if PRIVATE_PATH.search(text):
        raise DeployValidationError(f"ruta privada detectada: {relative}")
    if any(pattern.search(text) for pattern in CREDENTIAL_PATTERNS):
        raise DeployValidationError(f"posible credencial detectada: {relative}")


def _read_text(path: Path, relative: str) -> str:
    payload = path.read_bytes()
    if len(payload) > MAX_TEXT_BYTES:
        raise DeployValidationError(f"archivo de texto demasiado grande: {relative}")
    _scan_sensitive(payload, relative)
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DeployValidationError(f"texto no UTF-8: {relative}") from exc


def _check_url(value: str, relative: str) -> str | None:
    parsed = urlsplit(value.strip())
    scheme = parsed.scheme.lower()
    if scheme:
        if scheme != "https":
            raise DeployValidationError(f"esquema no permitido en {relative}: {scheme}")
        if parsed.hostname not in ALLOWED_EXTERNAL_HOSTS:
            raise DeployValidationError(f"host externo no permitido en {relative}")
        return None
    if parsed.netloc:
        raise DeployValidationError(f"URL protocol-relative no permitida: {relative}")
    return unquote(parsed.path) if parsed.path else None


class SafeHTMLParser(HTMLParser):
    def __init__(self, relative: str):
        super().__init__(convert_charrefs=True)
        self.relative = relative
        self.local_urls: list[str] = []
        self.in_json_script = False
        self.json_buffer: list[str] = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag not in ALLOWED_HTML_TAGS:
            raise DeployValidationError(f"tag HTML no permitido: {self.relative}: {tag}")
        names = [name.lower() for name, _value in attrs]
        if len(names) != len(set(names)):
            raise DeployValidationError(f"atributo HTML duplicado: {self.relative}")
        attr_map = {name.lower(): value for name, value in attrs}
        if tag == "meta" and "http-equiv" in attr_map:
            raise DeployValidationError(f"meta refresh/http-equiv no permitido: {self.relative}")
        for name, value in attr_map.items():
            if name == "style":
                raise DeployValidationError(f"style inline no permitido: {self.relative}")
            if name.startswith("on"):
                raise DeployValidationError(f"atributo activo no permitido: {self.relative}")
            if name not in HTML_ATTRS_BY_TAG[tag]:
                raise DeployValidationError(f"atributo HTML no permitido: {self.relative}: {name}")
            if name in URL_ATTRS and value:
                local = _check_url(value, self.relative)
                if local:
                    self.local_urls.append(local)
        if tag == "script":
            if attr_map != {"type": "application/ld+json"}:
                raise DeployValidationError(f"script HTML no permitido: {self.relative}")
            self.in_json_script = True
            self.json_buffer = []

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self.in_json_script:
            self.json_buffer.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self.in_json_script:
            try:
                json.loads("".join(self.json_buffer))
            except json.JSONDecodeError as exc:
                raise DeployValidationError(f"JSON-LD inválido: {self.relative}") from exc
            self.in_json_script = False

    def close(self):
        super().close()
        if self.in_json_script:
            raise DeployValidationError(f"script JSON-LD sin cerrar: {self.relative}")


def _validate_local_references(root: Path, source: Path, urls: list[str]) -> None:
    for raw_path in urls:
        candidate = root / raw_path.lstrip("/") if raw_path.startswith("/") else source.parent / raw_path
        resolved = candidate.resolve(strict=False)
        if resolved != root and root not in resolved.parents:
            raise DeployValidationError(f"referencia local fuera del sitio: {source.relative_to(root).as_posix()}")
        if raw_path.endswith("/"):
            resolved = resolved / "index.html"
        if not resolved.is_file():
            raise DeployValidationError(f"referencia local inexistente en {source.relative_to(root).as_posix()}: {raw_path}")


def _validate_headers(text: str) -> None:
    lines = text.splitlines()
    blocks: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in lines:
        if not line.strip():
            continue
        if not line.startswith((" ", "\t")):
            current = line.strip()
            if current in blocks:
                raise DeployValidationError("ámbito duplicado en _headers")
            blocks[current] = {}
            continue
        if current is None or ":" not in line:
            raise DeployValidationError("formato inválido en _headers")
        name, value = line.strip().split(":", 1)
        lowered_name = name.lower()
        if lowered_name in blocks[current]:
            raise DeployValidationError(f"header duplicado en _headers: {lowered_name}")
        blocks[current][lowered_name] = value.strip()
    if set(blocks) != {"/*"}:
        raise DeployValidationError("ámbito de _headers debe ser exactamente /*")
    headers = blocks["/*"]
    csp = headers.get("content-security-policy")
    if not csp:
        raise DeployValidationError("CSP ausente")
    parsed: dict[str, tuple[str, ...]] = {}
    for fragment in csp.split(";"):
        words = fragment.strip().split()
        if words:
            if words[0] in parsed:
                raise DeployValidationError(f"directiva CSP duplicada: {words[0]}")
            parsed[words[0]] = tuple(words[1:])
    if parsed != CSP_DIRECTIVES:
        raise DeployValidationError("CSP no coincide con la política permitida")
    required_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
    }
    for name, value in required_headers.items():
        if headers.get(name) != value:
            raise DeployValidationError(f"header de seguridad inválido: {name}")


def _validate_jpeg(path: Path, relative: str) -> None:
    payload = path.read_bytes()
    if len(payload) > MAX_IMAGE_BYTES:
        raise DeployValidationError(f"JPEG demasiado grande: {relative}")
    _scan_sensitive(payload, relative)
    _validate_jpeg_stream(payload, relative)
    try:
        with Image.open(path) as image:
            image.verify()
        with Image.open(path) as image:
            image.load()
            if image.format != "JPEG" or image.mode != "RGB" or image.size != (1600, 900):
                raise DeployValidationError(f"JPEG fuera del formato permitido: {relative}")
            if image.getexif() or set(image.info) - {"jfif", "jfif_version", "jfif_unit", "jfif_density"}:
                raise DeployValidationError(f"metadatos JPEG no permitidos: {relative}")
    except (UnidentifiedImageError, OSError, SyntaxError) as exc:
        raise DeployValidationError(f"JPEG inválido: {relative}") from exc


def _validate_jpeg_stream(payload: bytes, relative: str) -> None:
    if not payload.startswith(b"\xff\xd8"):
        raise DeployValidationError(f"JPEG sin SOI: {relative}")
    allowed_segments = {0xE0, 0xDB, 0xC0, 0xC4, 0xDA}
    position = 2
    saw_app0 = False
    saw_scan = False
    while position < len(payload):
        if payload[position] != 0xFF or position + 1 >= len(payload):
            raise DeployValidationError(f"JPEG con segmento inválido: {relative}")
        marker = payload[position + 1]
        if marker not in allowed_segments or position + 4 > len(payload):
            raise DeployValidationError(f"JPEG con marcador no permitido: {relative}")
        length = int.from_bytes(payload[position + 2:position + 4], "big")
        end = position + 2 + length
        if length < 2 or end > len(payload):
            raise DeployValidationError(f"JPEG con longitud inválida: {relative}")
        if marker == 0xE0:
            if saw_app0 or payload[position + 4:position + 9] != b"JFIF\x00":
                raise DeployValidationError(f"JPEG APP0 inválido: {relative}")
            saw_app0 = True
        if marker != 0xDA:
            position = end
            continue
        if saw_scan or not saw_app0:
            raise DeployValidationError(f"JPEG con scans/APP0 inválidos: {relative}")
        saw_scan = True
        cursor = end
        while cursor < len(payload):
            if payload[cursor] != 0xFF:
                cursor += 1
                continue
            if cursor + 1 >= len(payload):
                raise DeployValidationError(f"JPEG truncado: {relative}")
            code = payload[cursor + 1]
            if code == 0x00 or 0xD0 <= code <= 0xD7:
                cursor += 2
                continue
            if code == 0xD9:
                if cursor + 2 != len(payload):
                    raise DeployValidationError(f"JPEG no canónico o con datos anexados: {relative}")
                return
            raise DeployValidationError(f"JPEG con múltiples scans o marcador activo: {relative}")
        raise DeployValidationError(f"JPEG sin EOI: {relative}")
    raise DeployValidationError(f"JPEG sin scan: {relative}")


def _validate_svg(text: str, relative: str) -> None:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise DeployValidationError(f"SVG con DTD no permitido: {relative}")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise DeployValidationError(f"SVG inválido: {relative}") from exc
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag not in SVG_TAGS:
            raise DeployValidationError(f"SVG activo/no permitido: {relative}: {tag}")
        for name in element.attrib:
            attr = name.rsplit("}", 1)[-1]
            if attr.lower().startswith("on") or attr not in SVG_ATTRS:
                raise DeployValidationError(f"atributo SVG no permitido: {relative}: {attr}")


def _validate_css(text: str, relative: str) -> None:
    lowered = text.lower()
    if "@import" in lowered or "expression(" in lowered or "javascript:" in lowered or "file:" in lowered:
        raise DeployValidationError(f"CSS activo o URL no permitida: {relative}")
    for value in re.findall(r"url\(\s*['\"]?([^)'\"]+)", text, flags=re.IGNORECASE):
        _check_url(value, relative)


def _rx_url(value: str, relative: str) -> Path:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc != "rxnoticias.com"
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/")
    ):
        raise DeployValidationError(f"URL canónica inválida: {relative}")
    decoded = unquote(parsed.path.lstrip("/")) or "index.html"
    if ".." in Path(decoded).parts:
        raise DeployValidationError(f"URL canónica con traversal: {relative}")
    return Path(decoded)


def _require_exact_children(element: ET.Element, tags: set[str], context: str) -> dict[str, ET.Element]:
    children = list(element)
    names = [child.tag for child in children]
    if element.attrib or set(names) != tags or len(names) != len(tags):
        raise DeployValidationError(f"{context} estructura inválida")
    return {child.tag: child for child in children}


def _validate_xml(
    path: Path,
    text: str,
    site_root: Path,
    relative: str,
    article_paths: set[str],
) -> None:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise DeployValidationError(f"XML con DTD no permitido: {relative}")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise DeployValidationError(f"XML inválido: {relative}") from exc

    if path.name == "rss.xml":
        if root.tag != "rss" or root.attrib != {"version": "2.0"} or len(root) != 1 or root[0].tag != "channel":
            raise DeployValidationError("RSS raíz inválida")
        channel = root[0]
        if channel.attrib:
            raise DeployValidationError("RSS channel con atributos")
        children = list(channel)
        fixed_names = ("title", "link", "description", "language")
        for name in fixed_names:
            if sum(child.tag == name for child in children) != 1:
                raise DeployValidationError(f"RSS {name} ausente o duplicado")
        if any(child.tag not in set(fixed_names) | {"item"} for child in children):
            raise DeployValidationError("RSS contiene elementos inesperados")
        fixed = {child.tag: (child.text or "").strip() for child in children if child.tag in fixed_names}
        if not all(fixed.values()) or fixed["link"] != "https://rxnoticias.com/" or fixed["language"] != "es":
            raise DeployValidationError("RSS metadatos de channel inválidos")
        items = [child for child in children if child.tag == "item"]
        if len(items) != len(article_paths) or not items:
            raise DeployValidationError("RSS no corresponde al inventario de artículos")
        rss_paths: set[str] = set()
        item_tags = {"title", "link", "guid", "description", "pubDate", "category"}
        for item in items:
            values_elements = _require_exact_children(item, item_tags, "RSS item")
            values = {name: (element.text or "").strip() for name, element in values_elements.items()}
            if not all(values.values()) or values["link"] != values["guid"]:
                raise DeployValidationError("RSS item incompleto")
            try:
                published = email.utils.parsedate_to_datetime(values["pubDate"])
            except (TypeError, ValueError) as exc:
                raise DeployValidationError("RSS pubDate inválida") from exc
            if published is None or published.tzinfo is None:
                raise DeployValidationError("RSS pubDate inválida")
            article_path = _rx_url(values["link"], relative).as_posix()
            if article_path not in article_paths or article_path in rss_paths:
                raise DeployValidationError("RSS artículo inexistente o duplicado")
            rss_paths.add(article_path)
        if rss_paths != article_paths:
            raise DeployValidationError("RSS no cubre todos los artículos")
        return

    sitemap_ns = "http://www.sitemaps.org/schemas/sitemap/0.9"
    news_ns = "http://www.google.com/schemas/sitemap-news/0.9"
    urlset_tag = f"{{{sitemap_ns}}}urlset"
    url_tag = f"{{{sitemap_ns}}}url"
    loc_tag = f"{{{sitemap_ns}}}loc"
    if root.tag != urlset_tag or root.attrib or not list(root) or any(child.tag != url_tag for child in root):
        raise DeployValidationError(f"{path.stem} raíz o URLs inválidas")

    seen: set[str] = set()
    if path.name == "sitemap.xml":
        for url in root:
            children = _require_exact_children(url, {loc_tag}, "sitemap URL")
            loc = (children[loc_tag].text or "").strip()
            local_path = _rx_url(loc, relative).as_posix()
            if local_path in seen:
                raise DeployValidationError("sitemap contiene URL duplicada")
            seen.add(local_path)
        expected = {"index.html", *article_paths, *(f"categoria/{name}/index.html" for name in CATEGORIES)}
        if seen != expected:
            raise DeployValidationError("sitemap no corresponde al inventario público")
        return

    if path.name != "sitemap-news.xml":
        raise DeployValidationError("XML no reconocido")
    news_tag = f"{{{news_ns}}}news"
    publication_tag = f"{{{news_ns}}}publication"
    name_tag = f"{{{news_ns}}}name"
    language_tag = f"{{{news_ns}}}language"
    date_tag = f"{{{news_ns}}}publication_date"
    title_tag = f"{{{news_ns}}}title"
    for url in root:
        children = _require_exact_children(url, {loc_tag, news_tag}, "sitemap-news URL")
        local_path = _rx_url((children[loc_tag].text or "").strip(), relative).as_posix()
        if local_path not in article_paths or local_path in seen:
            raise DeployValidationError("sitemap-news artículo inexistente o duplicado")
        seen.add(local_path)
        news = _require_exact_children(children[news_tag], {publication_tag, date_tag, title_tag}, "sitemap-news news")
        publication = _require_exact_children(news[publication_tag], {name_tag, language_tag}, "sitemap-news publication")
        if (publication[name_tag].text or "").strip() != "RX Noticias" or (publication[language_tag].text or "").strip() != "es":
            raise DeployValidationError("sitemap-news publicación inválida")
        if not (news[title_tag].text or "").strip():
            raise DeployValidationError("sitemap-news título vacío")
        try:
            published = datetime.datetime.fromisoformat((news[date_tag].text or "").strip())
        except ValueError as exc:
            raise DeployValidationError("sitemap-news publication_date inválida") from exc
        if published.tzinfo is None:
            raise DeployValidationError("sitemap-news publication_date sin zona horaria")
    if not seen:
        raise DeployValidationError("sitemap-news vacío")


def _validate_site(site_root: Path, files: list[Path]) -> dict[str, int]:
    relatives = {path.relative_to(site_root).as_posix() for path in files}
    article_paths = {relative for relative in relatives if re.fullmatch(rf"articulos/{SLUG}\.html", relative)}
    if not article_paths:
        raise DeployValidationError("inventario de artículos vacío")
    missing = sorted(REQUIRED_SITE - relatives)
    if missing:
        raise DeployValidationError(f"artefacto requerido ausente: {', '.join(missing)}")
    if len(files) > MAX_SITE_FILES:
        raise DeployValidationError("cantidad de archivos del sitio excedida")
    for relative in relatives:
        if not _is_site_path_allowed(relative):
            raise DeployValidationError(f"ruta de sitio no permitida: {relative}")

    total = 0
    for path in files:
        relative = path.relative_to(site_root).as_posix()
        payload_size = path.stat().st_size
        total += payload_size
        if total > MAX_TOTAL_BYTES:
            raise DeployValidationError("artefacto total demasiado grande")
        suffix = path.suffix.lower()
        if suffix == ".jpg":
            _validate_jpeg(path, relative)
            continue
        text = _read_text(path, relative)
        if suffix == ".html":
            parser = SafeHTMLParser(relative)
            parser.feed(text)
            parser.close()
            _validate_local_references(site_root, path, parser.local_urls)
        elif suffix == ".css":
            _validate_css(text, relative)
        elif suffix == ".svg":
            _validate_svg(text, relative)
        elif suffix == ".xml":
            _validate_xml(path, text, site_root, relative, article_paths)
        elif path.name == "_headers":
            _validate_headers(text)
    return {"site_files": len(files), "bytes": total}


def validate_repository(root: Path | str, trusted_root: Path | str | None = None) -> dict[str, int]:
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or _is_reparse(root):
        raise DeployValidationError("raíz de repositorio inválida")
    files = _walk(root)
    if len(files) > MAX_REPO_FILES:
        raise DeployValidationError("cantidad de archivos del repositorio excedida")
    relative_map = {path.relative_to(root).as_posix(): path for path in files}
    allowed = INFRA_FILES | {name for name in relative_map if name.startswith("site/")}
    unexpected = sorted(set(relative_map) - allowed)
    missing_infra = sorted(INFRA_FILES - set(relative_map))
    if unexpected:
        raise DeployValidationError(f"archivo de repositorio no permitido: {unexpected[0]}")
    if missing_infra:
        raise DeployValidationError(f"infraestructura requerida ausente: {missing_infra[0]}")
    for relative, path in relative_map.items():
        if len(relative) > MAX_PATH_LENGTH or len(Path(relative).parts) > MAX_DEPTH:
            raise DeployValidationError(f"ruta demasiado profunda o larga: {relative}")
        if not relative.startswith("site/"):
            _read_text(path, relative)

    if trusted_root is not None:
        trusted = Path(trusted_root).resolve(strict=True)
        for relative in INFRA_FILES:
            if (trusted / relative).read_bytes() != relative_map[relative].read_bytes():
                raise DeployValidationError(f"infraestructura modificada en PR de contenido: {relative}")

    site_files = [path for relative, path in relative_map.items() if relative.startswith("site/")]
    report = _validate_site(root / "site", site_files)
    return {"repo_files": len(files), **report}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--trusted-root")
    args = parser.parse_args()
    try:
        report = validate_repository(args.root, args.trusted_root)
    except (DeployValidationError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **report}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
