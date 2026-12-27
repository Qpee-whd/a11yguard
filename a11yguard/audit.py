"""Deterministic, static HTML checks; not a complete WCAG conformance test."""
import re
from collections import Counter
from bs4 import BeautifulSoup, Comment, NavigableString, Tag


RULE_DIMENSIONS = {"contrast": "perceivable", "image-alt": "perceivable",
                   "name": "robust", "keyboard": "operable",
                   "focus-order": "operable", "heading-order": "understandable"}
NAMED_COLORS = dict(zip(
    "black silver gray white maroon red purple fuchsia green lime olive yellow navy blue teal aqua orange rebeccapurple grey transparent".split(),
    "000000 c0c0c0 808080 ffffff 800000 ff0000 800080 ff00ff 008000 00ff00 808000 ffff00 000080 0000ff 008080 00ffff ffa500 663399 808080 none".split()))
COVERAGE = ("仅静态 HTML 确定性检查，不代表完整 WCAG 检测或合规认证。颜色会合并内联样式与 <style> 中的简单 tag/.class/#id 选择器；"
            "不解析外部样式表、组合选择器、伪类、CSS 变量、伪元素、图像背景及运行时布局；键盘与读屏为静态模拟，需浏览器和人工复核。")


def _line(html: str, tag) -> int:
    return tag.sourceline or 1


def declarations(style: str) -> dict:
    """Split declaration boundaries, never match 'color' inside 'background-color'."""
    parts, current, depth, quote = [], [], 0, None
    for char in style:
        if quote:
            if char == quote and (not current or current[-1] != "\\"):
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        if char == ";" and not depth and not quote:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    result, important = {}, set()
    for part in parts:
        key, sep, value = part.partition(":")
        key = key.strip().lower()
        if not sep:
            continue
        priority = bool(re.search(r"!\s*important\s*$", value, re.I))
        if key in important and not priority:
            continue
        result[key] = re.sub(r"!\s*important\s*$", "", value, flags=re.I).strip()
        if priority:
            important.add(key)
    return result


def _collect_styles(soup) -> tuple[dict, list]:
    """Parse <style> blocks for simple selectors (tag, .class, #id). Skip combinators and @-rules."""
    matched = {}
    unparsed = []
    style_re = re.compile(r"([^{}]+)\{([^{}]*)\}", re.S)
    for style_tag in soup.find_all("style"):
        text = style_tag.string or ""
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        for rule_match in style_re.finditer(text):
            raw_selectors = rule_match.group(1).strip()
            raw_body = rule_match.group(2).strip()
            decls = declarations(raw_body)
            if not decls or not raw_selectors:
                continue
            for sel in raw_selectors.split(","):
                sel = sel.strip()
                if not sel or sel.startswith("@"):
                    unparsed.append(sel or raw_selectors)
                    continue
                if not re.fullmatch(r"(?:[a-zA-Z][a-zA-Z0-9-]*|[.#][a-zA-Z_][a-zA-Z0-9_-]*)", sel):
                    unparsed.append(sel)
                    continue
                matched.setdefault(sel, {}).update(decls)
    return matched, unparsed


def _tag_matches(tag, selector: str) -> bool:
    if not selector or not isinstance(tag, Tag):
        return False
    if selector.startswith("."):
        return selector[1:] in (tag.get("class") or [])
    if selector.startswith("#"):
        return tag.get("id") == selector[1:]
    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*", selector):
        return tag.name.lower() == selector.lower()
    return False


def parse_color(value: str | None):
    if not value:
        return None
    value = value.strip().lower()
    if value in NAMED_COLORS:
        value = "#" + NAMED_COLORS[value]
    if re.fullmatch(r"#[0-9a-f]{3}(?:[0-9a-f]{3})?", value):
        h = value[1:]
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    match = re.fullmatch(r"rgb\(\s*([^()]+)\s*\)", value)
    if match:
        components = re.split(r"\s*,\s*|\s+", match[1].strip())
        if len(components) == 3:
            try:
                values = tuple(float(c[:-1]) * 255 / 100 if c.endswith("%") else float(c) for c in components)
                if all(0 <= c <= 255 for c in values):
                    return values
            except ValueError:
                pass
    return None


def luminance(rgb):
    channels = [c / 255 for c in rgb]
    channels = [x / 12.92 if x <= .04045 else ((x + .055) / 1.055) ** 2.4 for x in channels]
    return .2126 * channels[0] + .7152 * channels[1] + .0722 * channels[2]


def contrast_ratio(foreground, background):
    a, b = luminance(foreground), luminance(background)
    return (max(a, b) + .05) / (min(a, b) + .05)


def color_hex(rgb):
    return "#%02x%02x%02x" % tuple(round(c) for c in rgb)


def suggested_color(fg, bg, threshold):
    candidates = []
    for endpoint in ((0, 0, 0), (255, 255, 255)):
        if contrast_ratio(endpoint, bg) < threshold:
            continue
        low, high = 0., 1.
        for _ in range(40):
            mid = (low + high) / 2
            color = tuple(round(a + (b - a) * mid) for a, b in zip(fg, endpoint))
            if contrast_ratio(color, bg) >= threshold:
                high = mid
            else:
                low = mid
        color = tuple(round(a + (b - a) * high) for a, b in zip(fg, endpoint))
        if contrast_ratio(color, bg) >= threshold:
            candidates.append((sum((a - b) ** 2 for a, b in zip(fg, color)), color))
    return color_hex(min(candidates, key=lambda item: item[0])[1]) if candidates else None


def selector(tag):
    # Structural paths avoid duplicate IDs, CSS escaping and repeated tag ambiguity.
    parts = []
    while isinstance(tag, Tag) and tag.name != "[document]":
        ordinal = 1 + sum(1 for sibling in tag.previous_siblings if isinstance(sibling, Tag) and sibling.name == tag.name)
        parts.append(f"{tag.name}:nth-of-type({ordinal})")
        tag = tag.parent
    return " > ".join(reversed(parts))


def hidden(tag):
    for node in [tag, *tag.parents]:
        if not isinstance(node, Tag):
            continue
        style = declarations(node.get("style", ""))
        if (node.name in {"script", "style", "template", "head"} or node.has_attr("hidden")
                or node.has_attr("inert") or str(node.get("aria-hidden", "")).lower() == "true"
                or style.get("display", "").lower() == "none"
                or style.get("visibility", "").lower() in {"hidden", "collapse"}
                or (node.name == "input" and node.get("type", "").lower() == "hidden")):
            return True
    return False


def visible_text(tag):
    parts = []
    for node in tag.descendants:
        if isinstance(node, Comment):
            continue
        if isinstance(node, NavigableString) and not hidden(node.parent):
            parts.append(str(node))
        elif isinstance(node, Tag) and node.name == "img" and not hidden(node):
            parts.append(node.get("alt", ""))
    return " ".join(" ".join(parts).split())


def accessible_name(tag, soup, seen=None):
    seen = set() if seen is None else set(seen)
    if id(tag) in seen:
        return ""
    seen.add(id(tag))
    refs = tag.get("aria-labelledby", "").split()
    names = []
    for ref in refs:
        target = soup.find(id=ref)
        if target is not None and id(target) not in seen:
            # Explicit references may name controls using visually hidden labels.
            names.append(target.get("aria-label") or target.get_text(" ", strip=True) or target.get("alt", ""))
    if " ".join(names).strip():
        return " ".join(names).strip()
    if str(tag.get("aria-label", "")).strip():
        return str(tag["aria-label"]).strip()
    if tag.name == "img":
        return tag.get("alt", "")
    if tag.name in {"input", "select", "textarea"}:
        labels = soup.find_all("label", attrs={"for": tag.get("id")}) if tag.get("id") else []
        wrapping = tag.find_parent("label")
        text = " ".join(visible_text(label) for label in labels + ([wrapping] if wrapping else []))
        if text:
            return text
        kind = tag.get("type", "text").lower()
        if kind == "image":
            return tag.get("alt", "")
        if kind in {"button", "submit", "reset"}:
            return tag.get("value") or {"submit": "提交", "reset": "重置"}.get(kind, "")
        return tag.get("title", "")
    return visible_text(tag) or tag.get("title", "")


def _font_size(value, parent=16):
    match = re.fullmatch(r"([\d.]+)(px|pt|em|rem|%)", value.strip().lower())
    if not match:
        return parent
    number, unit = float(match[1]), match[2]
    return number * {"px": 1, "pt": 4 / 3, "em": parent, "rem": 16, "%": parent / 100}[unit]


def _tabindex(tag):
    value = str(tag.get("tabindex", ""))
    return int(value) if re.fullmatch(r"\s*[+-]?\d+\s*", value) else None


def disabled(tag):
    if tag.name in {"button", "input", "select", "textarea", "fieldset", "option", "optgroup"} and tag.has_attr("disabled"):
        return True
    for parent in tag.parents:
        if isinstance(parent, Tag) and parent.name == "fieldset" and parent.has_attr("disabled"):
            legend = parent.find("legend", recursive=False)
            if legend is None or not any(node is legend for node in [tag, *tag.parents]):
                return True
    return False


def audit_html(html: str, task_id: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    nodes = soup.find_all(True)
    indices = {id(tag): i for i, tag in enumerate(nodes)}
    findings, contrast_examples = [], []
    counter = Counter()
    # 收集 <style> 标签里的简单选择器样式，inline 优先。
    style_blocks, unparsed_sel = _collect_styles(soup)

    def _merge_style(tag):
        """合并 <style> 标签匹配的声明 + inline style。inline 优先。"""
        merged = {}
        for sel, decls in sorted(style_blocks.items(), key=lambda item: 2 if item[0].startswith('#') else 1 if item[0].startswith('.') else 0):
            if _tag_matches(tag, sel):
                merged.update(decls)
        inline = declarations(tag.get("style", ""))
        merged.update(inline)
        return merged

    def add(rule, severity, message, tag, evidence=None, suggestion=None):
        details = {"node_index": indices[id(tag)], "element": tag.name, "text": visible_text(tag)[:300],
                   "attributes": dict(tag.attrs), "sourceline": _line(html, tag), **(evidence or {})}
        findings.append({"id": f"{rule}-{len(findings) + 1}", "rule": rule, "severity": severity,
                         "dimension": RULE_DIMENSIONS[rule], "message": message, "line": _line(html, tag),
                         "selector": selector(tag), "evidence": details, "suggested_fix": suggestion})
        counter[severity] += 1

    computed = {}
    previous = 0
    for tag in nodes:
        parent_fg, parent_bg, parent_size, parent_weight = computed.get(id(tag.parent), ((0, 0, 0), (255, 255, 255), 16, 400))
        style = _merge_style(tag)
        fg = parent_fg if style.get("color", "inherit").lower() in {"inherit", "unset", "currentcolor"} else parse_color(style["color"])
        bg = parent_bg
        for key, value in style.items():
            if key in {"background", "background-color"}:
                bg = parent_bg if value.lower() in {"transparent", "inherit", "unset"} else parse_color(value)
        size = _font_size(style.get("font-size", ""), parent_size)
        weight_value = style.get("font-weight", "bold" if tag.name in {"b", "strong"} or re.fullmatch(r"h[1-6]", tag.name) else str(parent_weight))
        weight = 700 if weight_value in {"bold", "bolder"} else 400 if weight_value == "normal" else int(weight_value) if weight_value.isdigit() else parent_weight
        computed[id(tag)] = fg, bg, size, weight
        if hidden(tag):
            continue
        own_text = any(isinstance(child, NavigableString) and str(child).strip() for child in tag.children)
        has_text = own_text or (tag.name in {"button", "input"} and bool(tag.get("value")))
        if fg is not None and bg is not None and has_text:
            threshold = 3. if size >= 24 or (weight >= 700 and size >= 18.6666666667 - 1e-9) else 4.5
            ratio = contrast_ratio(fg, bg)
            item = {"selector": selector(tag), "node_index": indices[id(tag)], "foreground": color_hex(fg),
                    "background": color_hex(bg), "ratio": round(ratio, 2), "threshold": threshold,
                    "passes": ratio >= threshold, "font_size_px": size, "font_weight": weight}
            contrast_examples.append(item)
            if ratio < threshold:
                recommended = suggested_color(fg, bg, threshold)
                add("contrast", "critical", f"文字对比度 {ratio:.2f}:1 低于 {threshold}:1", tag,
                    {**item, "suggested_foreground": recommended, "ratio_raw": ratio}, f"前景色改为 {recommended}")
        if tag.name == "img" and "alt" not in tag.attrs and not accessible_name(tag, soup) and tag.get("role") not in {"presentation", "none"}:
            add("image-alt", "high", "图片缺少替代文本", tag, suggestion="基于上下文补充 alt 草稿，语义待人工确认")
        if (tag.name in {"button", "a", "input", "select", "textarea"} or tag.get("role") in {"button", "link"}) and not accessible_name(tag, soup):
            add("name", "high", "控件缺少可访问名称", tag, suggestion="补充名称草稿，操作含义待人工确认")
        if tag.has_attr("onclick") and tag.name not in {"button", "input", "select", "textarea", "summary"} and not (tag.name == "a" and tag.has_attr("href")):
            add("keyboard", "high", "非原生交互元素的 onclick 不能保证键盘操作", tag, suggestion="改用 button；移除事件脚本，功能需人工重新接入")
        if (_tabindex(tag) or 0) > 0:
            add("focus-order", "medium", "正值 tabindex 破坏自然焦点顺序", tag, suggestion="将 tabindex 改为 0")
        if re.fullmatch(r"h[1-6]", tag.name):
            level = int(tag.name[1])
            target = min(level, previous + 1) if previous else level
            if level != target:
                add("heading-order", "medium", f"标题从 H{previous} 跳级到 H{level}", tag,
                    {"target_level": target}, f"改为 H{target}")
            previous = target

    focusable = []
    for tag in nodes:
        if hidden(tag) or disabled(tag):
            continue
        tab = _tabindex(tag)
        if tab is not None and tab < 0:
            continue
        native = tag.name in {"button", "input", "select", "textarea", "summary"} or (tag.name in {"a", "area"} and tag.has_attr("href"))
        if native or tab is not None or tag.get("contenteditable", "false").lower() in {"", "true"}:
            focusable.append((tab if tab and tab > 0 else float("inf"), indices[id(tag)], tag))
    focus_path = [{"order": i, "element": tag.name, "name": accessible_name(tag, soup) or "未命名（需人工补充）",
                   "selector": selector(tag), "node_index": index}
                  for i, (_, index, tag) in enumerate(sorted(focusable, key=lambda entry: entry[:2]), 1)]
    sequence = []
    for tag in nodes:
        if hidden(tag):
            continue
        if re.fullmatch(r"h[1-6]", tag.name) or tag.name in {"button", "a", "img", "input", "select", "textarea"} or tag.get("role") in {"button", "link"}:
            if tag.name == "img" and (tag.get("alt") == "" or tag.get("role") in {"presentation", "none"}):
                continue
            sequence.append(f"{tag.name}：{accessible_name(tag, soup) or '未命名（需人工补充）'}")
    penalties = Counter()
    for finding in findings:
        penalties[RULE_DIMENSIONS[finding["rule"]]] += {"critical": 25, "high": 12, "medium": 8}[finding["severity"]]
    scores = {dimension: max(0, min(100, 100 - penalties[dimension])) for dimension in ("perceivable", "operable", "understandable", "robust")}
    scores["overall"] = round(sum(scores[key] * weight for key, weight in zip(scores, (.30, .30, .25, .15))), 1)
    return {"task_id": task_id, "status": "RUNNING", "findings": findings, "scores": scores,
            "contrast_examples": contrast_examples, "focus_path": focus_path, "screen_reader_sequence": sequence,
            "summary": {"finding_count": len(findings), "severity_counts": dict(counter), "coverage": COVERAGE,
                        "mode": "deterministic-offline", "llm_connected": False,
                        "style_sources": {"inline_only": not bool(style_blocks), "class_selectors_parsed": len(style_blocks),
                                          "unparsed_selectors": unparsed_sel}}}
