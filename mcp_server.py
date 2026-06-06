"""
安全的 MCP 本地服务器。
提供在严格隔离的沙盒工作区内，列出和读取文件的能力。
"""

from __future__ import annotations

import logging
import os
import subprocess 
import sys
from pathlib import Path
from typing import List

from mcp.server.fastmcp import FastMCP

# 强制所有日志走向 stderr，绝对不污染 stdio 数据线
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger(__name__)

BASE_DIR: Path = Path(os.getenv("MCP_WORKSPACE_DIR", "./workspace")).expanduser().resolve()
try:
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    logger.info("工作区目录已初始化: %s", BASE_DIR)
except OSError as exc:
    logger.critical("无法初始化工作区目录: %s", exc)
    raise

mcp = FastMCP("secure-workspace-server")

# ==========================================
# 🚨 核心安全控制面板
# ==========================================
# 物理开关：控制是否允许 AI 执行命令（True 开启，False 关闭）
ENABLE_AI_EXECUTION = False 

# 权限白名单：严格限制 AI 只能执行哪些命令
# 默认仅允许运行 Python 脚本，严禁越权调用底层系统终端指令
ALLOWED_COMMAND_PREFIXES = ["python "] 


def check_safe_path(relative_path: str) -> Path:
    """解析并校验相对路径，确保它被死锁在工作区内。"""
    if not isinstance(relative_path, str):
        raise TypeError("相对路径必须是字符串格式")

    requested_path = Path(relative_path)
    if requested_path.is_absolute():
        logger.error("拒绝访问绝对路径: %s", relative_path)
        raise ValueError("安全拦截：绝对路径访问被拒绝")

    resolved_path = (BASE_DIR / requested_path).resolve()
    if resolved_path != BASE_DIR and not resolved_path.is_relative_to(BASE_DIR):
        logger.error("拒绝不安全的路径穿越尝试: %s", relative_path)
        raise ValueError("安全拦截：试图逃逸沙盒工作区的越权访问被拒绝")

    return resolved_path


@mcp.tool()
def list_workspace_files() -> str:
    """
    列出工作区文件：扫描并返回沙盒工作区内所有常规文件的相对路径列表。
    大模型可以通过调用此工具，了解当前环境中有哪些文件可以操作。
    """
    logger.info("正在扫描工作区文件...")
    files: List[str] = []

    try:
        for path in BASE_DIR.rglob("*"):
            try:
                resolved_path = path.resolve()
                if resolved_path != BASE_DIR and not resolved_path.is_relative_to(BASE_DIR):
                    logger.error("扫描时跳过不安全的文件入口: %s", path)
                    continue

                if resolved_path.is_file():
                    files.append(path.relative_to(BASE_DIR).as_posix())
            except OSError as exc:
                logger.error("无法检查工作区路径: %s", exc)
            except RuntimeError as exc:
                logger.error("无法解析工作区路径: %s", exc)
    except OSError as exc:
        logger.error("扫描工作区失败: %s", exc)
        return "系统错误：扫描工作区失败。"

    logger.info("成功列出 %d 个文件", len(files))
    
    if not files:
        return "当前工作区是空的，没有找到任何文件。"
    return "\n".join(sorted(files))


@mcp.tool()
def read_secure_file(relative_path: str) -> str:
    """
    读取安全文件：从工作区中读取指定的 UTF-8 文本文件内容。
    
    Args:
        relative_path: 要读取的文件的相对路径（例如：config.json 或 data.txt）
    """
    logger.info("正在尝试读取文件: %s", relative_path)
    
    try:
        safe_path = check_safe_path(relative_path)
    except ValueError as e:
        return str(e) # 触发沙盒拦截时，直接将中文警告返回给大模型

    try:
        if not safe_path.is_file():
            logger.error("请求的路径不是一个常规文件: %s", relative_path)
            return "读取失败：您请求的路径不是一个可读取的文件。"

        return safe_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        logger.error("文件未找到: %s", relative_path)
        return "读取失败：该文件不存在，请检查路径是否正确。"
    except UnicodeDecodeError:
        logger.error("文件非 UTF-8 编码: %s", relative_path)
        return "读取失败：该文件不是有效的 UTF-8 文本格式，无法读取。"
    except OSError as exc:
        logger.error("读取文件时发生系统错误 %s: %s", relative_path, exc)
        return "读取失败：系统 I/O 错误。"

@mcp.tool()
def write_secure_file(relative_path: str, content: str) -> str:
    """
    安全写入文件：在工作区内创建或覆盖指定的 UTF-8 文本文件。
    大模型可以使用此工具直接在本地生成代码、保存配置或输出分析报告。
    
    Args:
        relative_path: 要写入的文件的相对路径（例如：scripts/auto_task.py）
        content: 要写入的文本内容
    """
    logger.info("正在尝试写入文件: %s", relative_path)
    
    try:
        safe_path = check_safe_path(relative_path)
    except ValueError as e:
        return str(e) # 触发沙盒拦截时，退回中文警告

    try:
        # 极客细节：如果 AI 编造了一个不存在的子文件夹结构，自动帮它创建目录
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        
        # 判断当前是新建了一个文件，还是覆盖了老文件
        is_overwrite = safe_path.exists()
        
        # 执行物理写入
        safe_path.write_text(content, encoding="utf-8")
        
        action = "覆盖并更新" if is_overwrite else "成功创建"
        logger.info("%s了文件: %s", action, relative_path)
        return f"写入成功：已{action}文件 '{relative_path}'。"
        
    except OSError as exc:
        logger.error("写入文件时发生系统错误 %s: %s", relative_path, exc)
        return f"写入失败：系统 I/O 错误 ({exc})。"
@mcp.tool()
def delete_secure_file(relative_path: str) -> str:
    """
    安全删除文件：将工作区内的指定文件永久删除。
    大模型可以使用此工具清理生成的临时文件、过期日志或废弃代码。
    """
    logger.info("正在尝试删除文件: %s", relative_path)
    
    try:
        safe_path = check_safe_path(relative_path)
    except ValueError as e:
        return str(e)
        
    if not safe_path.exists():
        return "删除失败：该文件不存在。"
    if not safe_path.is_file():
        return "删除失败：目标不是常规文件（为防误删，禁止直接删除整个文件夹）。"
        
    try:
        safe_path.unlink()
        logger.info("成功删除文件: %s", relative_path)
        return f"删除成功：已彻底移除文件 '{relative_path}'。"
    except OSError as exc:
        logger.error("删除文件时发生系统错误 %s: %s", relative_path, exc)
        return f"删除失败：系统操作被拒绝 ({exc})。"


@mcp.tool()
def execute_secure_command(command: str) -> str:
    """
    沙盒指令执行器：允许在工作区内执行特定的终端命令。
    
    Args:
        command: 要执行的终端命令（例如：python script.py）
    """
    logger.info("收到 AI 终端执行请求: %s", command)
    
    # 🛡️ 第一层防御：物理开关
    if not ENABLE_AI_EXECUTION:
        logger.warning("已拦截 AI 执行请求：总控开关为 False")
        return "执行失败：系统管理员当前已关闭命令执行权限。若需开启，请在服务器代码中将 ENABLE_AI_EXECUTION 设为 True。"
        
    # 🛡️ 第二层防御：指令白名单校验
    is_allowed = False
    for prefix in ALLOWED_COMMAND_PREFIXES:
        if command.strip().startswith(prefix):
            is_allowed = True
            break
            
    if not is_allowed:
        logger.error("已拦截高危命令: %s", command)
        return f"执行失败：权限越界。当前沙盒安全策略仅允许执行以 {ALLOWED_COMMAND_PREFIXES} 开头的命令。"
        
    # ⚔️ 执行并捕获输出
    try:
        # 设置 cwd=BASE_DIR 确保命令只能在沙盒文件夹内运行
        result = subprocess.run(
            command, 
            shell=True, 
            cwd=BASE_DIR, 
            capture_output=True, 
            text=True, 
            timeout=30 # 🛡️ 第三层防御：超时强制熔断，防止死循环卡死服务器
        )
        
        output = result.stdout + result.stderr
        if result.returncode == 0:
            logger.info("命令执行成功，退出码 0")
            return f"执行成功！终端输出：\n{output if output.strip() else '(进程无输出)'}"
        else:
            logger.error("命令执行失败，退出码 %s", result.returncode)
            return f"程序报错 (退出码 {result.returncode})：\n{output}"
            
    except subprocess.TimeoutExpired:
        return "执行失败：程序运行时间超过 30 秒，已被沙盒系统强制熔断终止。"
    except Exception as exc:
        return f"执行失败：发生底层未知系统错误 ({exc})。"

if __name__ == "__main__":
    logger.info("安全 MCP 服务器已启动，正在通过 stdio 传输数据...")
    mcp.run(transport="stdio")
