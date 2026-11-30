"""Contract-honouring fakes for every port in csb.ports (one per port)."""
from tests.fakes.ports import (  # noqa: F401
    ALL_FAKES,
    FakeAccessVerifier,
    FakeApprovalChannel,
    FakeAuditSink,
    FakeClock,
    FakeCloudflareApi,
    FakeConfigStore,
    FakeEventBus,
    FakeNotifier,
    FakeProcessSupervisor,
    FakeServiceUserManager,
    FakeSshConfigResolver,
    FakeSshExecutor,
    FakeTargetInstaller,
    FakeTunnelController,
)
