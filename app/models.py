"""Every table, for code that works across domains.

Each domain defines its own in app/modules/<domain>/models.py.
"""

from app.core.orm import Base
from app.modules.cloud.models import (
    CloudAccount,
    CloudConnection,
    CloudResource,
    ConnectionSetup,
    DiscoveryScope,
    ResourceSnapshot,
)
from app.modules.compliance.models import (
    Assessment,
    Control,
    Framework,
    PolicyControl,
)
from app.modules.identity.models import (
    Invitation,
    Permission,
    Role,
    RolePermission,
    TenantMember,
    User,
)
from app.modules.intelligence.models import (
    AiAnalysis,
    AiConversation,
    AiKnowledgeChunk,
    AiMessage,
)
from app.modules.operations.models import (
    AuditLog,
    Notification,
    NotificationRead,
    ScanJob,
)
from app.modules.organization.models import (
    Subscription,
    Tenant,
)
from app.modules.remediation.models import (
    RemediationApproval,
    RemediationPlan,
    RemediationTask,
)
from app.modules.security.models import (
    CheckResult,
    FindingEvent,
    FindingEvidence,
    PolicyVersion,
    PostureSnapshot,
    ResourceRelationship,
    RiskAssessment,
    SecurityFinding,
    SecurityPolicy,
)

__all__ = [
    "AiAnalysis",
    "AiConversation",
    "AiKnowledgeChunk",
    "AiMessage",
    "Assessment",
    "AuditLog",
    "Base",
    "CheckResult",
    "CloudAccount",
    "CloudConnection",
    "CloudResource",
    "ConnectionSetup",
    "Control",
    "DiscoveryScope",
    "FindingEvent",
    "FindingEvidence",
    "Framework",
    "Invitation",
    "Notification",
    "NotificationRead",
    "Permission",
    "PolicyControl",
    "PolicyVersion",
    "PostureSnapshot",
    "RemediationApproval",
    "RemediationPlan",
    "RemediationTask",
    "ResourceRelationship",
    "ResourceSnapshot",
    "RiskAssessment",
    "Role",
    "RolePermission",
    "ScanJob",
    "SecurityFinding",
    "SecurityPolicy",
    "Subscription",
    "Tenant",
    "TenantMember",
    "User",
]
