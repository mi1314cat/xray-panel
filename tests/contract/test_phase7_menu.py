"""阶段 7：菜单全量对齐 CLI 的契约测试。

- 菜单↔CLI 映射：menu.py 中每项标注的等价 CLI 命令路径必须真实存在于
  cli.USAGE 展开的命令集合中（防菜单标注漂移/死命令）。
- 无死选项：MENU 每项处理函数可调用且互不重复，编号连续可达；
  源码中 input 只出现在统一的 _ask（EOF 语义单点保证）。
- EOF 立即退出 / 无效选择后 EOF 不崩溃：子进程喂 stdin，隔离环境
  （临时 XCORE_HOME 等 + XCORE_SERVICE_MODE=none，方式同 test_cli.py）。
"""
import itertools
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from xcore import cli, menu  # noqa: E402


def usage_command_paths():
    """把 cli.USAGE 的命令区展开为命令路径集合。

    例: "server node add|del|list" -> {server node add, server node del, ...}
    参数（--xxx、[..]、<..>）与中文说明截断该行命令部分。
    """
    paths = set()
    in_commands = False
    for line in cli.USAGE.splitlines():
        if line.strip() == "命令:":
            in_commands = True
            continue
        if not in_commands:
            continue
        if not line.startswith("  "):
            break
        tokens = []
        for tok in line.split():
            if tok.startswith(("-", "[", "<")) or \
                    not re.fullmatch(r"[a-z][a-z0-9|-]*", tok):
                break
            tokens.append(tok.split("|"))
        if not tokens:
            continue
        for combo in itertools.product(*tokens):
            paths.add(" ".join(combo))
    return paths


def menu_items():
    for title, items in menu.MENU:
        for i, (label, cli_path, fn) in enumerate(items, 1):
            yield title, i, label, cli_path, fn


class TestMenuCliMapping(unittest.TestCase):
    def test_usage_parser_sanity(self):
        paths = usage_command_paths()
        for expected in ("version", "status", "kernel status",
                         "config check", "server node add",
                         "server batch add", "client tun enable",
                         "client webui status"):
            self.assertIn(expected, paths)

    def test_every_menu_cli_path_exists_in_usage(self):
        paths = usage_command_paths()
        for title, i, label, cli_path, _fn in menu_items():
            self.assertIn(cli_path, paths,
                          f"{title}菜单 {i}) {label} 标注的 CLI "
                          f"'{cli_path}' 不在 cli USAGE 中")

    def test_cli_annotation_present_in_menu_source(self):
        source = (REPO / "src" / "xcore" / "menu.py").read_text(
            encoding="utf-8")
        for _title, _i, _label, cli_path, _fn in menu_items():
            self.assertIn(f'"{cli_path}"', source)

    def test_categories_and_coverage(self):
        self.assertEqual([t for t, _ in menu.MENU],
                         ["服务端", "客户端", "系统"])
        covered = {cli_path for *_x, cli_path, _fn in
                   ((t, i, l, c, f) for t, i, l, c, f in menu_items())}
        required = {
            "server node list", "server node add", "server node del",
            "server preset list", "server batch add",
            "server cert list", "server cert check",
            "server nginx list", "server nginx check",
            "server share list", "server share create",
            "server fallback status", "server landing start",
            "server landing stop", "server landing status",
            "server service status", "server service restart",
            "server outbound list", "server routing show",
            "server dns show",
            "client node list", "client node switch", "client node test",
            "client node add", "client node del",
            "client subscription list", "client subscription update",
            "client service status", "client service restart",
            "client inbound show", "client routing show",
            "client dns show", "client webui status",
            "client webui start", "client webui stop",
            "client tun status", "client tun enable",
            "client tun confirm", "client tun disable",
            "status", "version", "kernel status", "config check",
        }
        self.assertEqual(required - covered, set())

    def test_no_dead_options(self):
        seen = set()
        for title, i, label, _cli_path, fn in menu_items():
            self.assertTrue(callable(fn), f"{title} {i}) {label} 无处理函数")
            self.assertNotIn(fn, seen, f"{title} {i}) {label} 处理函数重复")
            seen.add(fn)
        # 编号连续：每类 1..N 全部有项（构造方式保证，此处锁死回归）
        for title, items in menu.MENU:
            self.assertGreater(len(items), 0, title)

    def test_input_only_via_ask(self):
        # 所有输入统一经 _ask，EOF->退出语义单点保证，不漏接
        source = (REPO / "src" / "xcore" / "menu.py").read_text(
            encoding="utf-8")
        self.assertEqual(source.count("input("), 1)
        self.assertIn("except EOFError", source)


class MenuSubprocessCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.env = dict(os.environ)
        self.env.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": str(root / "no-kernel"),
            "XCORE_SERVICE_MODE": "none",
            "PYTHONPATH": str(REPO / "src"),
        })

    def tearDown(self):
        self.td.cleanup()

    def run_menu(self, stdin_text):
        return subprocess.run(
            [sys.executable, "-c",
             "from xcore.menu import run_menu; raise SystemExit(run_menu())"],
            input=stdin_text, capture_output=True, text=True, timeout=30,
            env=self.env)


class TestMenuEofAndInvalid(MenuSubprocessCase):
    def test_eof_immediately_exits_zero(self):
        r = self.run_menu("")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("服务端", r.stdout)

    def test_invalid_then_eof(self):
        r = self.run_menu("99\nabc\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("无效选择", r.stderr)

    def test_eof_inside_submenu_exits(self):
        r = self.run_menu("1\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("server node list", r.stdout)

    def test_eof_inside_parameter_prompt_exits(self):
        # 服务端 -> 删除节点 -> 在 id 提示处 EOF，应立即退出不崩溃
        r = self.run_menu("1\n3\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_invalid_in_submenu_then_back_and_exit(self):
        r = self.run_menu("2\n99\n0\n0\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("无效选择", r.stderr)
        self.assertIn("client tun enable", r.stdout)

    def test_readonly_items_in_isolated_env_do_not_crash(self):
        # 系统: 版本/内核状态；服务端: 节点列表/预置/分享列表/出站/路由/DNS；
        # 客户端: 节点列表/订阅列表/入口/路由/DNS/TUN 状态。均只读。
        stdin = ("3\n2\n3\n0\n"
                 "1\n1\n4\n10\n18\n19\n20\n0\n"
                 "2\n1\n6\n10\n11\n12\n16\n0\n"
                 "0\n")
        r = self.run_menu(stdin)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
