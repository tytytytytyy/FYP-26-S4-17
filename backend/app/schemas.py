"""Shared data formats. This file and docs/formats.md must always match: change both in the same pull request.

FastAPI uses these classes to check every request and response (bad data gets a 422)
and to build the Swagger page at http://localhost:8000/docs.
"""

from datetime import date, datetime
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Generic, Literal, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, IPvAnyAddress, field_validator, model_validator

from app.rules import check_condition

T = TypeVar("T")

MAX_FLOWS_PER_BATCH = 500


# ---------- Shared building blocks ----------


class Page(BaseModel, Generic[T]):
    """Every list endpoint returns this shape."""

    items: list[T]
    total: int


class Role(str, Enum):
    owner = "owner"
    soc_manager = "soc_manager"
    analyst = "analyst"
    senior_analyst = "senior_analyst"
    it_admin = "it_admin"
    ml_engineer = "ml_engineer"
    admin = "admin"


class UserRef(BaseModel):
    """Short user info shown on alerts, e.g. who it is assigned to."""

    id: int
    name: str


# ---------- 1. Flow and 2. Heartbeat (sensor to backend) ----------


class Flow(BaseModel):
    """One flow record from CICFlowMeter. The sensor is found from X-Sensor-Key, not the body."""

    flow_id: UUID = Field(
        description="Random UUID made by the sensor; lets the backend skip resends"
    )
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255, description="IANA protocol number: 6 TCP, 17 UDP, 1 ICMP")
    start_time: datetime = Field(description="Flow start time, UTC")
    duration_ms: float = Field(ge=0)
    total_bytes: int = Field(ge=0, description="Bytes in both directions")
    features: dict[str, float] = Field(
        default_factory=dict,
        description="CICFlowMeter columns the model uses, named as in CIC-IDS2017",
    )


class FlowBatch(BaseModel):
    """Body of POST /api/flows."""

    # The 500 limit is checked in the endpoint, so the sensor gets 413 (not 422) as agreed.
    flows: list[Flow] = Field(min_length=1, description=f"At most {MAX_FLOWS_PER_BATCH} flows")


class FlowBatchResult(BaseModel):
    received: int
    duplicates: int = 0


class Heartbeat(BaseModel):
    """Body of POST /api/sensors/heartbeat, sent every 30 s."""

    version: str
    buffered_flows: int = Field(0, ge=0, description="Flows waiting in the sensor's local buffer")
    interface: str | None = Field(
        None, max_length=50, description="Network card the sensor watches, e.g. enp0s3"
    )


# ---------- Sensors ----------


class SensorStatus(str, Enum):
    online = "Online"
    offline = "Offline"


class SensorCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)  # "  " counts as empty

    name: str = Field(min_length=1, max_length=100)


class SensorRename(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)  # "  " counts as empty

    name: str = Field(min_length=1, max_length=100)


class Sensor(BaseModel):
    id: int
    name: str
    status: SensorStatus
    last_seen: datetime | None = Field(None, description="Last heartbeat or flow batch")
    flows_last_hour: int = 0
    interface: str | None = None
    version: str | None = None
    created_at: datetime


class SensorCreated(BaseModel):
    """Returned once by POST /api/sensors. The key is never shown again."""

    id: int
    name: str
    sensor_key: str


# ---------- 3. Alert ----------


class Severity(str, Enum):
    low = "Low"
    medium = "Medium"
    high = "High"
    critical = "Critical"


class DetectionType(str, Enum):
    known_attack = "Known attack"  # Random Forest
    anomaly = "Anomaly"  # Isolation Forest
    custom_rule = "Custom rule"  # a workspace's own detection rule (UC-SU-40)


class AlertStatus(str, Enum):
    new = "New"
    in_progress = "In Progress"
    escalated = "Escalated"
    closed = "Closed"


class Disposition(str, Enum):
    true_positive = "True Positive"
    benign_positive = "Benign Positive"
    false_positive = "False Positive"


class Mitre(BaseModel):
    tactic: str
    technique: str = Field(description='e.g. "T1110 Brute Force"')


class FeatureImpact(BaseModel):
    """One SHAP top feature."""

    feature: str
    impact: float


class Alert(BaseModel):
    """Returned by GET /api/alerts and /api/alerts/{id}, and pushed over the WebSocket."""

    id: int
    created_at: datetime
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    detection_type: DetectionType
    attack_category: str | None = Field(None, description="None for Anomaly alerts")
    mitre: Mitre | None = Field(None, description="None for Anomaly alerts")
    explanation: list[FeatureImpact] | None = Field(
        None, description="SHAP top features, highest impact first. None until SHAP is built"
    )
    status: AlertStatus = AlertStatus.new
    assigned_to: UserRef | None = None
    assigned_role: str | None = Field(
        None, description="Role of the person it is assigned to, so the page knows who may take over"
    )
    escalated_by: str | None = Field(
        None, description="Who escalated it (from the Activity log). Only set while Escalated"
    )
    disposition: Disposition | None = None
    disposition_reason: str | None = None
    closed_at: datetime | None = None
    sensors: list[str] = Field(default_factory=list, description="Names of sensors that saw it")
    rule_name: str | None = Field(None, description="The custom rule that raised it, if any")
    flow: Flow


class AlertHistoryItem(BaseModel):
    at: datetime
    user: UserRef | None = Field(None, description="None for actions by the system")
    action: str
    note: str | None = None


# ---------- Triage request bodies ----------


class AssignRequest(BaseModel):
    """Empty body = assign to me. user_id is for UC-SU-32 (later sprint).

    reason is needed only to take an escalated alert from another reviewer.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    user_id: int | None = None
    reason: str | None = Field(None, max_length=1000)


class NoteRequest(BaseModel):
    """POST /api/alerts/{id}/notes. A note cannot be edited or deleted afterwards."""

    model_config = ConfigDict(str_strip_whitespace=True)  # "   " counts as empty

    note: str = Field(min_length=1, max_length=1000)


class CloseRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)  # "   " counts as empty

    disposition: Disposition
    reason: str = Field(min_length=1, max_length=1000)


class EscalateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)  # "   " counts as empty

    reason: str = Field(min_length=1, max_length=1000)


# ---------- Whitelist and thresholds ----------


class WhitelistIn(BaseModel):
    ip_or_cidr: str = Field(description='One IP "10.0.0.5" or a range "10.0.0.0/24"')
    note: str | None = None

    @field_validator("ip_or_cidr")
    @classmethod
    def check_ip(cls, value: str) -> str:
        network: IPv4Network | IPv6Network = ip_network(value, strict=False)
        return str(network)


class WhitelistEntry(WhitelistIn):
    id: int
    created_by: UserRef
    created_at: datetime


class Thresholds(BaseModel):
    min_confidence: float = Field(
        ge=0, le=1, description="Alerts below this confidence are not raised"
    )


class ThresholdSettings(Thresholds):
    """GET /api/settings/thresholds: the workspace threshold and the range it must stay in."""

    allowed_min: float = Field(description="Lowest threshold allowed, set by the ML Engineer")
    allowed_max: float = Field(description="Highest threshold allowed, set by the ML Engineer")
    default: float = Field(description="Global default, used by Reset to Default")


class ModelImprovementUpdate(BaseModel):
    """PUT /api/settings/model-improvement (UC-SU-51)."""

    share: bool = Field(description="Include this workspace's labelled alerts in future retraining")
    agreed: bool = Field(
        default=False, description="The Owner clicked I Agree; required to turn sharing on"
    )


class ModelImprovementSettings(BaseModel):
    share: bool
    consented_at: datetime | None = Field(
        description="When sharing was last turned on; empty while sharing is off"
    )


# ---------- Detection rules ----------


class RuleCondition(BaseModel):
    """One condition of a rule (UC-SU-40 S-1), for example dst_port equals 22."""

    model_config = ConfigDict(str_strip_whitespace=True)

    field: Literal["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "total_bytes", "duration_ms"]
    operator: Literal["equals", "not_equals", "greater_than", "less_than", "in_range", "in_subnet"]
    value: str = Field(max_length=50)
    value_to: str | None = Field(None, max_length=50, description="Upper end, for in_range only")

    @model_validator(mode="after")
    def check_value(self) -> "RuleCondition":
        self.value, self.value_to = check_condition(self.field, self.operator, self.value, self.value_to)
        return self


class RuleIn(BaseModel):
    """Body of POST /api/rules and PUT /api/rules/{id}."""

    model_config = ConfigDict(str_strip_whitespace=True)  # "  " counts as empty

    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(None, max_length=500)
    conditions: list[RuleCondition] = Field(min_length=1, max_length=10)
    match: Literal["all", "any"] = Field("all", description="all = AND, any = OR")
    severity: Severity
    attack_category: str = Field(min_length=1, max_length=100)
    is_active: bool = True


class Rule(RuleIn):
    id: int
    alerts_triggered: int = Field(0, description="Alerts this rule has raised")
    created_by: UserRef | None = None
    created_at: datetime
    updated_at: datetime


# ---------- Dashboard and model ----------


class DashboardSummary(BaseModel):
    by_severity: dict[str, int]
    by_category: dict[str, int]
    by_status: dict[str, int]


class CategoryScore(BaseModel):
    """Recall for one attack category, measured on the held-back set."""

    category: str = Field(description="The attack category, for example DDoS")
    flows: int = Field(ge=0, description="Flows of this category in the held-back set")
    recall: float = Field(ge=0, le=1, description="Share of those flows that raised an alert")


class ModelPerformance(BaseModel):
    version: str
    trained_at: datetime
    precision: float = Field(ge=0, le=1)
    recall: float = Field(ge=0, le=1)
    f1: float = Field(ge=0, le=1)
    false_positive_rate: float = Field(ge=0, le=1)
    labels_used: int = 0
    models: list[str] = Field(description="The models in use, for example Random Forest")
    base_dataset: str = Field(description="The public dataset the models were first trained on")
    labels_by_disposition: dict[str, int] = Field(
        default_factory=dict, description="Analyst labels collected since the last training"
    )
    by_category: list[CategoryScore] = Field(
        default_factory=list, description="Recall per attack category, A to Z"
    )


# ---------- 4. WebSocket messages ----------


class SensorStatusEvent(BaseModel):
    sensor_id: int
    name: str
    status: SensorStatus
    last_seen: datetime | None = None


class TrafficTick(BaseModel):
    sensor_id: int
    flows_per_sec: float
    alerts_last_min: int


class WsMessage(BaseModel):
    type: Literal["alert.created", "alert.updated", "sensor.status", "traffic.tick"]
    data: Alert | SensorStatusEvent | TrafficTick


# ---------- 5. Auth and account ----------


class TrialSignup(BaseModel):
    company: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    # UC-UU-02 S-1 step 5: optional, unticked by default.
    share_for_model_improvement: bool = False


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: Role


class LoginStep(BaseModel):
    """The answer to a correct password. With next_step empty the user is logged in. Otherwise
    there is no access_token yet, and mfa_token is sent with the next request:
    mfa_code = POST /api/auth/mfa/verify, mfa_setup = POST /api/auth/mfa/setup."""

    access_token: str | None = None
    token_type: str = "bearer"
    role: Role | None = None
    next_step: Literal["mfa_code", "mfa_setup"] | None = None
    mfa_token: str | None = None


class MfaLoginStep(BaseModel):
    mfa_token: str


class MfaCode(BaseModel):
    code: str = Field(min_length=6, max_length=20, description="6-digit code or a backup code")


class MfaLoginCode(MfaCode):
    mfa_token: str


class MfaConfirm(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str | None = Field(None, max_length=20, description="Needed once MFA is on")


class MfaSetup(BaseModel):
    secret: str = Field(description="To type into the app if the QR code can't be scanned")
    otpauth_url: str = Field(description="What the QR code holds")


class MfaBackupCodes(BaseModel):
    backup_codes: list[str] = Field(description="Shown once")


class MfaEnabled(LoginResponse):
    backup_codes: list[str] = Field(description="Shown once")


class MfaStatus(BaseModel):
    enabled: bool
    required: bool
    backup_codes_left: int


class ForgotPassword(BaseModel):
    email: EmailStr


class ResetLinkCheck(BaseModel):
    token: str


class ResetPassword(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


class ChangePassword(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class Workspace(BaseModel):
    id: int
    name: str
    plan: Literal["trial", "subscribed", "read_only"]
    trial_ends_at: datetime | None = None


class Me(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: Role
    created_at: datetime | None = None
    workspace: Workspace | None = Field(None, description="None for staff (Admin, ML Engineer)")


class MeUpdate(BaseModel):
    # Trims spaces first, so a name of only spaces fails min_length instead of saving as blank.
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str | None = Field(None, min_length=1, max_length=100)

    @model_validator(mode="after")
    def something_to_change(self) -> "MeUpdate":
        if self.name is None:
            raise ValueError("Nothing to update")
        return self


# ---------- Model retraining (ML Engineer) ----------


class RetrainRequest(BaseModel):
    """Which labels to train on (UC-ML-14 S-1). Leave both empty for all accepted labels."""

    date_from: date | None = None
    date_to: date | None = None

    @model_validator(mode="after")
    def check_range(self) -> "RetrainRequest":
        if self.date_from and self.date_to and self.date_from > self.date_to:
            raise ValueError("date_from must not be after date_to")
        return self


class MetricChange(BaseModel):
    """One score the deploy gate saw move, with its value before and after."""

    metric: str = Field(description="For example precision, or recall: DDoS (one attack category)")
    before: float | None
    after: float | None


class RetrainOutcome(BaseModel):
    """What the deploy gate decided about the new model."""

    version: str = Field(description="The new model version, for example v2")
    status: str = Field(
        description="Auto-approved (deployed), Held (needs review) or No change (not deployed)"
    )
    improved: list[MetricChange]
    worsened: list[MetricChange]
    precision: float | None
    recall: float | None
    f1: float | None
    false_positive_rate: float | None
    analyst_labels: dict[str, int] = Field(description="Labels trained on, counted per label")


class ModelScores(BaseModel):
    """The active model's scores on the held-back set, kept so a run can show "before"."""

    version: str
    precision: float | None
    recall: float | None
    f1: float | None
    false_positive_rate: float | None


class RetrainPreview(BaseModel):
    """What a run would train on, shown before the ML Engineer confirms (UC-ML-14 step 6)."""

    labels: int = Field(description="Accepted labels in the scope, from opted-in workspaces")
    labels_by_disposition: dict[str, int]
    running: bool = Field(description="True while a run is in progress (5a)")


class RetrainRunStatus(BaseModel):
    run_id: str
    status: Literal["running", "finished", "failed"]
    started_at: datetime
    finished_at: datetime | None = None
    before: ModelScores | None = Field(
        None, description="The active model's scores when the run started"
    )
    outcome: RetrainOutcome | None = Field(None, description="Set when status is finished")
    error: str | None = Field(None, description="Set when status is failed")


# ---------- 9. Feedback (UC-SU-22, UC-AD-18) ----------

FEEDBACK_MAX = 1000


class FeedbackCategory(str, Enum):
    bug = "Bug report"
    feature = "Feature request"
    general = "General"


class FeedbackStatus(str, Enum):
    new = "New"
    reviewed = "Reviewed"


class FeedbackCreate(BaseModel):
    """Body of POST /api/feedback."""

    category: FeedbackCategory
    rating: int = Field(ge=1, le=5)
    comments: str = Field(description=f"1 to {FEEDBACK_MAX} characters, spaces at the ends removed")

    @field_validator("comments")
    @classmethod
    def check_comments(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Please enter your comments")
        if len(value) > FEEDBACK_MAX:
            raise ValueError("Comments must be 1,000 characters or less")
        return value


class FeedbackSender(BaseModel):
    id: int
    name: str
    email: str


class FeedbackEntry(BaseModel):
    id: int
    category: FeedbackCategory
    rating: int
    comments: str
    status: FeedbackStatus
    created_at: datetime
    sender: FeedbackSender | None = Field(None, description="null if the user was deleted")
    workspace: str | None = Field(None, description="Company name, null if the workspace was deleted")


# ---------- Admin: user management (UC-AD-07 to 12) ----------


class StaffRole(str, Enum):
    """The two Vigil staff roles. Customer roles come from the workspace, not from an Admin."""

    ml_engineer = "ml_engineer"
    admin = "admin"


class AccountStatus(str, Enum):
    active = "active"
    unverified = "unverified"
    suspended = "suspended"


class AdminUser(BaseModel):
    """One account as the Admin portal shows it. company and plan are None for staff."""

    id: int
    name: str
    email: str
    role: Role
    company: str | None = None
    plan: Literal["trial", "subscribed", "read_only"] | None = None
    status: AccountStatus
    email_verified: bool
    mfa_enabled: bool = False
    created_at: datetime | None = None


class StaffCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    role: StaffRole
    admin_password: str = Field(min_length=1, max_length=128)


class RoleChange(BaseModel):
    role: StaffRole
    admin_password: str = Field(min_length=1, max_length=128)


class SuspendRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=1000)
    admin_password: str = Field(min_length=1, max_length=128)


# ---------- Admin: audit log (UC-AD-14, 15) ----------


class UserContact(BaseModel):
    id: int
    name: str
    email: str


class AuditLogEntry(BaseModel):
    """One line of GET /api/admin/audit-log. user is null for system actions or a deleted user."""

    id: int
    at: datetime
    user: UserContact | None = None
    role: Role | None = None
    action: str
    target: str | None = None
    detail: str | None = None

class MemberRole(str, Enum):
    """Roles an Owner can give a team member. Owner and the two staff roles cannot be invited."""

    soc_manager = "soc_manager"
    senior_analyst = "senior_analyst"
    analyst = "analyst"
    it_admin = "it_admin"


class MemberStatus(str, Enum):
    active = "active"
    invited = "invited"  # the link is still valid but the password is not set yet
    invite_expired = "invite_expired"  # the link ran out: the Owner can resend or cancel it
    suspended = "suspended"


class MemberInvite(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    role: MemberRole


class TeamMember(BaseModel):
    """One person in the workspace as the Team page shows it (UC-PU-06)."""

    id: int
    name: str
    email: str
    role: Role
    status: MemberStatus
    joined_at: datetime
    invite_expires_at: datetime | None = None  # only while the invite is waiting