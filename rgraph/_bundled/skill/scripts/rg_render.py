"""把一个 `reasoning-graph.yaml` 内联进可视化 HTML 模板，生成自包含的预烘焙 HTML。

通用件（属全局 reasoning-graph skill，不假定任何项目布局）：yaml 是唯一机读真理源（格式见同级
`SKILL.md`/`docs/SCHEMA.md`），本脚本只做「读 yaml → 塞进模板占位符 `/*__RG_JSON__*/`」的构建步骤，
不重复定义/转写任何节点数据。喂法 A（drag-drop）不需要它；它是喂法 B（预烘焙/服务端注入）的参考实现。

用法::

    python rg_render.py --yaml <项目>/reasoning-graph.yaml [--template TEMPLATE] [--out 输出路径] [--force]

    --template 默认用本 skill 自带的 assets/rg-viewer.html；--yaml 默认相对 CWD 的
    docs/reasoning-graph.yaml；--out 默认相对 CWD 的 reasoning-graph.html。项目侧一律显式传参。

渲染前会先跑 `rg_validate` 的结构校验，**有问题就拒绝出活**（`--force` 可强行渲染）：非法字段值
（如词表外的 status）不挡在这里，就会变成一个能写盘、能打开、却在浏览器里白屏的 HTML。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

_SKILL_ROOT = Path(__file__).resolve().parents[1]
# skill 不拥有数据：yaml/out 默认相对 CWD（项目侧一律显式传 --yaml/--out）。
_DEFAULT_YAML = Path("docs/reasoning-graph.yaml")
# 模板默认用 skill 自带的 viewer（唯一前端源）。
_DEFAULT_TEMPLATE = _SKILL_ROOT / "assets" / "rg-viewer.html"
_DEFAULT_OUT = Path("reasoning-graph.html")

_PLACEHOLDER_START = "/*__RG_JSON__*/"
_PLACEHOLDER_END = "/*__RG_JSON_END__*/"


def _validate(data: dict) -> list[str]:
    """复用同目录 rg_validate 的结构校验（按文件路径加载，不依赖 skill 怎么被安装/是否在 sys.path）。"""
    import importlib.util

    sibling = Path(__file__).resolve().with_name("rg_validate.py")
    if not sibling.exists():  # 只拷了本文件、没带 rg_validate.py 的情况
        raise SystemExit(f"找不到校验器 {sibling}（把 rg_validate.py 一起拷过来，闸门依赖它）")
    spec = importlib.util.spec_from_file_location("rg_validate", sibling)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.validate(data)


def build(yaml_path: Path, template_path: Path, output_path: Path, *, force: bool = False) -> Path:
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))

    # 结构校验闸门：**必须是构建的第一步**。rg_validate 是完整校验（id 重复 / 悬空 dep / 缺字段 /
    # 词表外取值全都查），所以这里不再自己写一遍轻量检查——那种"轻量检查在前、完整校验在后"的顺序会让
    # 它覆盖到的错误永远抛在闸门之前，报错难读，还绕开了 --force。
    # 为什么必须挡在构建期：非法字段值不挡，就会静默产出一个含非法值的产物（viewer 有兜底、不会崩，
    # 但也只是把坏节点画成一个带 ⚠ 的条目，很容易被当成正常数据看过去）——错在 yaml、症状在前端，
    # 归因成本是校验成本的几十倍。--force 留给"明知有历史遗留问题、只想先看图"的场合。
    errors = _validate(data)
    if errors:
        head = "\n".join("  - " + e for e in errors[:20])
        more = f"\n  …… 另有 {len(errors) - 20} 条" if len(errors) > 20 else ""
        msg = f"{yaml_path} 有 {len(errors)} 个一致性问题：\n{head}{more}"
        if not force:
            raise SystemExit(msg + "\n拒绝渲染（修 yaml，或加 --force 强行渲染）")
        print(msg + "\n以上问题已按 --force 忽略，继续渲染。", file=sys.stderr)

    nodes = data["nodes"]

    # 注入 {nodes, title}:title 为 yaml 顶层可选字段(项目自定义左上角标题;缺省 None→模板通用标题)。
    payload = json.dumps(
        {"nodes": nodes, "title": data.get("title")}, ensure_ascii=False, separators=(",", ":")
    )
    # 防止 payload 里出现 "</script" 提前把 <script> 标签截断。
    payload = payload.replace("</", "<\\/")

    template = template_path.read_text(encoding="utf-8")
    start_idx = template.index(_PLACEHOLDER_START)
    end_idx = template.index(_PLACEHOLDER_END) + len(_PLACEHOLDER_END)
    html = template[:start_idx] + payload + template[end_idx:]

    out_path = output_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    return out_path


def main() -> int:
    ap = argparse.ArgumentParser(description="把推理图谱 yaml 内联进可视化 HTML 模板")
    ap.add_argument("--yaml", type=Path, default=_DEFAULT_YAML, help="推理图谱 yaml 路径")
    ap.add_argument("--template", type=Path, default=_DEFAULT_TEMPLATE, help="HTML 模板路径")
    ap.add_argument("--out", type=Path, default=_DEFAULT_OUT, help="输出 HTML 路径")
    ap.add_argument("--force", action="store_true", help="yaml 有一致性问题时仍然渲染(默认拒绝)")
    args = ap.parse_args()

    out_path = build(args.yaml, args.template, args.out, force=args.force)
    print(f"写入: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
