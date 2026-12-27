"""Offline, allowlisted repair templates. All output still requires human review."""
import difflib
import re
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, Comment

from .audit import audit_html, declarations
from .security import validate_repair_html


SAFE_TAGS = set("html head body title meta style address article aside footer header h1 h2 h3 h4 h5 h6 main nav section blockquote div dl dt dd figure figcaption hr li ol p pre ul a abbr b bdi bdo br cite code data del dfn em i ins kbd mark q rp rt ruby s samp small span strong sub sup time u var wbr area audio img map track video table caption colgroup col tbody td tfoot th thead tr button datalist fieldset form input label legend meter optgroup option output progress select textarea details summary".split())
URL_ATTRS = {"href", "src", "action", "formaction", "poster", "cite", "background", "longdesc", "xlink:href"}
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"


def _safe_url(value):
    value = re.sub(r"[\x00-\x20\x7f]+", "", str(value))
    try:
        scheme = urlsplit(unquote(value)).scheme.lower()
    except ValueError:
        return False
    return scheme in {"", "http", "https", "mailto", "tel"}


def _sanitize(soup, preview=False):
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()
    for tag in list(soup.find_all(True)):
        if tag.name is None:
            continue
        if tag.name not in SAFE_TAGS:
            tag.decompose()
            continue
        if tag.name == "style":
            css = tag.get_text()
            css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
            css = re.sub(r"@import\b[^;]*;?", "", css, flags=re.I)
            css = re.sub(r"@font-face\s*\{[^}]*\}", "", css, flags=re.I)
            css = re.sub(r"url\s*\([^)]*\)", "none", css, flags=re.I)
            css = re.sub(r"expression\s*\([^)]*\)", "", css, flags=re.I)
            if not css.strip():
                tag.decompose()
            else:
                tag.string = css
            continue
        if tag.name == "meta":
            if not tag.has_attr("charset"):
                tag.decompose()
            continue
        for key in list(tag.attrs):
            lowered = key.lower()
            if lowered.startswith("on") or lowered in {"srcdoc", "srcset", "ping", "autofocus", "autoplay", "is", "nonce", "integrity", "http-equiv"}:
                del tag[key]
                continue
            if lowered in URL_ATTRS:
                value = str(tag[key]).strip()
                if preview and lowered == "src" and value.lower().startswith("data:image/"):
                    continue
                if preview and lowered == "href" and tag.name == "a" and re.fullmatch(r"#[A-Za-z][A-Za-z0-9_-]*", value):
                    continue
                if preview and lowered == "id" and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value):
                    continue
                if preview or not _safe_url(tag[key]):
                    del tag[key]
        if tag.has_attr("style"):
            safe = {}
            for key, value in declarations(tag["style"]).items():
                if (not re.fullmatch(r"[a-z-]+", key) or key in {"behavior", "-moz-binding"}
                        or re.search(r"url\s*\(|expression\s*\(|@|\\|[<>]", value, re.I)):
                    continue
                safe[key] = value
            if safe:
                tag["style"] = "; ".join(f"{key}: {value}" for key, value in safe.items())
            else:
                del tag["style"]
        if preview:
            for key in {"action", "formaction", "target", "download", "contenteditable", "tabindex"}:
                tag.attrs.pop(key, None)
            if tag.name in {"button", "input", "select", "textarea"}:
                tag["disabled"] = ""
            if tag.name in {"audio", "video"}:
                tag.attrs.pop("controls", None)
    return soup


def _preview(html):
    soup = _sanitize(BeautifulSoup(html, "html.parser"), preview=True)
    if soup.html is None:
        root = soup.new_tag("html")
        body = soup.new_tag("body")
        for child in list(soup.contents):
            body.append(child.extract())
        root.append(body)
        soup.append(root)
    if soup.head is None:
        head = soup.new_tag("head")
        soup.html.insert(0, head)
    meta = soup.new_tag("meta", attrs={"http-equiv": "Content-Security-Policy", "content": CSP})
    soup.head.insert(0, meta)
    return str(soup)


def _context(tag):
    if tag.get("title", "").strip():
        return tag["title"].strip()[:120]
    figure = tag.find_parent("figure")
    if figure and figure.find("figcaption"):
        return figure.find("figcaption").get_text(" ", strip=True)[:120]
    heading = tag.find_previous(re.compile(r"^h[1-6]$"))
    if heading:
        return heading.get_text(" ", strip=True)[:120]
    filename = unquote(urlsplit(tag.get("src", "")).path).rsplit("/", 1)[-1]
    return filename[:120] or "页面图像"


def generate_repair(html: str, findings: list[dict], patch_id: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    # Bind IDs and locations to a fresh audit; never execute client-supplied patches,
    # evidence values, arbitrary selectors or suggested HTML.
    canonical = {item["id"]: item for item in audit_html(html, "repair")["findings"]}
    nodes = soup.find_all(True)
    before = str(soup)  # Same serialization on both sides keeps original newlines.
    changed, notes, seen = [], [], set()
    for supplied in findings:
        finding = canonical.get(supplied.get("id"))
        if (not finding or finding["id"] in seen or supplied.get("rule") != finding["rule"]
                or supplied.get("selector") != finding["selector"]):
            continue
        seen.add(finding["id"])
        tag = nodes[finding["evidence"]["node_index"]]
        rule = finding["rule"]
        if rule == "image-alt" and tag.name == "img":
            tag["alt"] = _context(tag)
            notes.append("alt 根据图片附近标题生成，仍需人工确认是否准确描述图片内容。")
        elif rule == "name":
            tag["aria-label"] = f"{tag.get('title') or '未命名操作'}（操作含义待人工确认）"
        elif rule == "focus-order":
            tag["tabindex"] = "0"
        elif rule == "heading-order":
            tag.name = f"h{finding['evidence']['target_level']}"
        elif rule == "contrast":
            color = finding["evidence"]["suggested_foreground"]
            if not color:
                continue
            # Append after existing declarations, including !important values.
            tag["style"] = tag.get("style", "").rstrip("; ") + f"; color: {color} !important"
        elif rule == "keyboard":
            destination = tag.get("data-href", "")
            if tag.name == "div" and destination.startswith("#") and re.fullmatch(r"#[A-Za-z][A-Za-z0-9_-]*", destination):
                tag.name = "a"
                tag["href"] = destination
                tag.attrs.pop("data-href", None)
                tag["style"] = tag.get("style", "").rstrip("; ") + "; text-decoration:none"
                notes.append("带站内跳转目标的假控件已转换为原生链接，鼠标与键盘均可导航。")
            else:
                tag.name = "button"
                tag["type"] = "button"
                tag.attrs.pop("href", None)
                notes.append("假按钮已转换为原生 button；脚本已移除，业务行为需人工重新接入。")
            tag.attrs.pop("onclick", None)
            tag.attrs.pop("role", None)
        else:
            continue
        changed.append(finding["id"])
    fixed = str(_sanitize(soup))
    validate_repair_html(fixed)
    diff = "".join(difflib.unified_diff(before.splitlines(True), fixed.splitlines(True), fromfile="before.html", tofile="after.html"))
    return {"patch_id": patch_id, "status": "REVIEW_PENDING", "fixed_html": fixed, "diff": diff,
            "changed_findings": changed, "preview_before": _preview(html), "preview_after": _preview(fixed),
            "mode": "deterministic-offline", "source": "local_template", "llm_connected": False,
            "review_notes": list(dict.fromkeys(notes)),
            "security_note": "生成输出始终净化脚本、危险嵌入及事件属性；安全移除也计入 diff。预览移除资源及交互，仍需前端空 sandbox。"}
