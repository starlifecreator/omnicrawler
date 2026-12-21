"""宿主内置 PDF 文本处理器：PDF 种子开箱进主记录流（ISSUE-06）。

此前 PDF 响应被判为 binary 只落附件、零记录且整跑报 succeeded；
完整工作台（表格/OCR/五表）仍是可选插件 document-workbench，
但「抓到 PDF → 文本进主记录」是采集支柱的基本交付，不应依赖插件
装没装、信任没信任。本处理器只读文字层（pypdf 优先，pdfplumber 兜底，
均为 pdf extra 的既有依赖、延迟导入）；失败按类别抛
:class:`PdfDeliveryError`，由管线隔离为 warning + partial_success，
绝不静默零记录报成功。
"""

from __future__ import annotations

import hashlib
import io
from typing import Any

from ..core.artifact_kinds import PDF_CONTENT_TYPE, PDF_MAGIC, url_suffix
from ..core.models import ExtractedRecord, FetchResult, ProcessResult

#: 主记录 text 上限（与 TextProcessor 同量级；超出截断并在记录中明示）。
_MAX_TEXT_CHARS = 200_000
#: 页数上限：防病态 PDF 把单文档展开成无界工作量；超出明示截断。
_MAX_PAGES = 2_000

#: 一键补齐命令（装工作台插件 + 启用 + 验信任），与 CLI 同名。
ENSURE_PDF_COMMAND = "omnicrawler plugins ensure-pdf --config <任务配置>"


class PdfDeliveryError(RuntimeError):
    """PDF 已抓到但未能交付主记录；category 供摘要 warning 分类。"""

    def __init__(self, category: str, message: str, action: str) -> None:
        super().__init__(message)
        self.category = category
        self.action = action


def is_pdf_result(result: FetchResult) -> bool:
    """响应是否应按 PDF 交付：魔数/声明类型优先，后缀仅作弱信号。

    后缀 .pdf 但 Content-Type 是 HTML/JSON/文本时，多半是错误页或
    登录页，按声明类型走原处理器，不把 HTML 当 PDF 解析失败。
    """
    if result.body[:8].lstrip().startswith(PDF_MAGIC):
        return True
    content_type = (result.content_type or "").split(";", 1)[0].strip().lower()
    if content_type == PDF_CONTENT_TYPE:
        return True
    if url_suffix(result.final_url) == ".pdf":
        return not (
            "html" in content_type
            or "json" in content_type
            or content_type.startswith("text/")
        )
    return False


def classify_pdf_failure(exc: BaseException) -> tuple[str, str]:
    """把 PDF 链失败归类为 (category, 下一步动作)。

    三类必须分开（ISSUE-06 验收 3）：未装 / 未信任 / 解析失败；
    另含依赖缺失、无文字层。供管线 warning 与 PDF 阶段隔离共用。
    """
    if isinstance(exc, PdfDeliveryError):
        return exc.category, exc.action
    message = str(exc)
    if "未安装" in message or "plugin_not_installed" in message:
        return (
            "pdf_plugin_not_installed",
            f"运行 {ENSURE_PDF_COMMAND} 一键补齐（装 document-workbench + 启用 + 验信任），"
            "或只用宿主内置文本提取",
        )
    if "未在信任列表" in message or "未在本地信任列表" in message or "签名校验" in message or "未通过签名" in message:
        return (
            "pdf_plugin_untrusted",
            f"运行 {ENSURE_PDF_COMMAND} 重新安装维护者签名版本并验信任；"
            "确认作者身份后也可把创作者加入本地信任列表。未信任前不会加载该插件",
        )
    if isinstance(exc, ModuleNotFoundError):
        return (
            "pdf_dependency_missing",
            "安装 PDF 依赖：pip install 'omnicrawler-platform[pdf]'，"
            f"或运行 {ENSURE_PDF_COMMAND} 补齐工作台",
        )
    return (
        "pdf_parse_failed",
        "核对该 PDF 是否损坏/加密；扫描件无文字层需文档工作台 OCR"
        f"（{ENSURE_PDF_COMMAND}）",
    )


def _extract_with_pypdf(body: bytes) -> tuple[list[str], dict[str, Any]]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(body))
    if reader.is_encrypted:
        # 空口令能打开的按普通文档读；打不开明示加密，不猜口令。
        try:
            opened = reader.decrypt("")
        except Exception as exc:  # noqa: BLE001
            raise PdfDeliveryError(
                "pdf_encrypted", "PDF 已加密且空口令无法打开",
                "提供解密后的 PDF，或在文档工作台中处理加密文档",
            ) from exc
        if not opened:
            raise PdfDeliveryError(
                "pdf_encrypted", "PDF 已加密且空口令无法打开",
                "提供解密后的 PDF，或在文档工作台中处理加密文档",
            )
    pages: list[str] = []
    for page in reader.pages[:_MAX_PAGES]:
        pages.append(page.extract_text() or "")
    meta: dict[str, Any] = {"page_count": len(reader.pages), "parser": "pypdf"}
    info = reader.metadata
    if info is not None and getattr(info, "title", None):
        meta["title"] = str(info.title)
    return pages, meta


def _extract_with_pdfplumber(body: bytes) -> tuple[list[str], dict[str, Any]]:
    import pdfplumber

    with pdfplumber.open(io.BytesIO(body)) as document:
        pages = [(page.extract_text() or "") for page in document.pages[:_MAX_PAGES]]
        return pages, {"page_count": len(document.pages), "parser": "pdfplumber"}


def extract_pdf_pages(body: bytes) -> tuple[list[str], dict[str, Any]]:
    """提取逐页文本；依赖缺失/解析失败/无文字层分别抛分类错误。"""
    errors: list[BaseException] = []
    for extractor in (_extract_with_pypdf, _extract_with_pdfplumber):
        try:
            pages, meta = extractor(body)
        except PdfDeliveryError:
            raise
        except ModuleNotFoundError as exc:
            errors.append(exc)
            continue
        except Exception as exc:  # noqa: BLE001 - 换一个解析器再判死
            errors.append(exc)
            continue
        if any(page.strip() for page in pages):
            return pages, meta
        raise PdfDeliveryError(
            "pdf_no_text",
            "PDF 已抓到但没有可提取的文字层（疑似扫描件），主记录零交付",
            f"运行 {ENSURE_PDF_COMMAND} 补齐文档工作台后启用 OCR，或提供带文字层的 PDF",
        )
    if errors and all(isinstance(item, ModuleNotFoundError) for item in errors):
        raise PdfDeliveryError(
            "pdf_dependency_missing",
            "PDF 已抓到但宿主缺少 PDF 解析依赖（pypdf/pdfplumber），主记录零交付",
            "安装 PDF 依赖：pip install 'omnicrawler-platform[pdf]'，"
            f"或运行 {ENSURE_PDF_COMMAND} 补齐工作台",
        )
    detail = "; ".join(f"{type(item).__name__}: {item}" for item in errors)
    raise PdfDeliveryError(
        "pdf_parse_failed",
        f"PDF 已抓到但解析失败，主记录零交付（{detail}）",
        "核对该 PDF 是否损坏/加密；扫描件无文字层需文档工作台 OCR"
        f"（{ENSURE_PDF_COMMAND}）",
    )


class PDFProcessor:
    """auto 模式下 PDF 响应的默认处理器：一条文档记录进主记录流。"""

    def __init__(self, config: Any = None) -> None:
        self.config = config

    def process(self, result: FetchResult) -> ProcessResult:
        pages, meta = extract_pdf_pages(result.body)
        text = "\n\n".join(page.strip() for page in pages if page.strip())
        truncated = len(text) > _MAX_TEXT_CHARS or int(meta.get("page_count", 0)) > _MAX_PAGES
        title = str(meta.get("title") or "").strip()
        if not title:
            title = next((line.strip() for line in text.splitlines() if line.strip()), "")[:200]
        digest = hashlib.sha256(result.body).hexdigest()
        record = ExtractedRecord(
            result.final_url,
            "pdf_document",
            {
                "url": result.final_url,
                "title": title,
                "text": text[:_MAX_TEXT_CHARS],
                "content_type": PDF_CONTENT_TYPE,
                "page_count": int(meta.get("page_count", len(pages))),
                "pages_with_text": sum(1 for page in pages if page.strip()),
                "pdf_sha256": digest,
                "text_truncated": truncated,
            },
            {"pdf_sha256": digest, "parser": meta.get("parser", "")},
        )
        return ProcessResult(records=[record])
