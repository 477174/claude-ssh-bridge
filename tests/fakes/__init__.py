"""Contract-honouring fakes for every port in csb.ports (one per port)."""
from tests.fakes.executor import FakeExecutor, FakeExecutorServer  # noqa: F401
from tests.fakes.ports import (  # noqa: F401
    ALL_FAKES,
    FakeAccessVerifier,
    FakeApprovalChannel,
    FakeAuditSink,
    FakeClock,
    FakeCloudflareApi,
    FakeConfigStore,
    FakeEventBus,
    FakeProcessSupervisor,
    FakeServiceUserManager,
    FakeSshExecutor,
    FakeTunnelController,
)
