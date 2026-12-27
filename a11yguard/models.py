from enum import Enum
from typing import Annotated, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, StrictBool

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$")]
FindingIdentifier = Annotated[str, Field(max_length=128, pattern=r"^(contrast|image-alt|name|keyboard|focus-order|heading-order)-[1-9][0-9]*$")]

class TaskStatus(str, Enum):
    DRAFT = "DRAFT"
    RUNNING = "RUNNING"
    REVIEW_PENDING = "REVIEW_PENDING"
    APPROVED = "APPROVED"

class AuditRequest(BaseModel):
    html: str = Field(min_length=1, max_length=1_000_000)
    model_config = ConfigDict(extra="forbid")
    source: Literal["paste", "url", "upload", "snapshot", "test"] = "paste"

class UrlRequest(BaseModel):
    url: HttpUrl

class RepairRequest(BaseModel):
    html: str = Field(min_length=1, max_length=1_000_000)
    model_config = ConfigDict(extra="forbid")
    finding_ids: list[FindingIdentifier] = Field(default_factory=list, max_length=1000)
    task_id: Identifier | None = None

class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: StrictBool

class AuditFinding(BaseModel):
    id: str
    rule: str
    severity: str
    message: str
    line: int = 1
    selector: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    suggested_fix: str | None = None

class AuditResult(BaseModel):
    task_id: str
    status: TaskStatus
    findings: list[AuditFinding]
    scores: dict[str, float]
    contrast_examples: list[dict[str, Any]]
    focus_path: list[dict[str, Any]]
    screen_reader_sequence: list[str]
    summary: dict[str, Any]

class RepairResult(BaseModel):
    patch_id: str
    status: TaskStatus
    fixed_html: str
    diff: str
    changed_findings: list[str]
    preview_before: str
    preview_after: str
