"""Contract-honouring fakes for every port in csb.ports (one per port)."""
from tests.fakes.ports import (  # noqa: F401
    FakeApprovalChannel, FakeAuditSink, FakeClock, FakeCloudflareApi, FakeConfigStore, FakeEventBus,
    FakeNotifier, FakeProcessSupervisor, FakeAccessVerifier, FakeSshExecutor, FakeTargetInstaller,
    FakeServiceUserManager, FakeSshConfigResolver,
    FakeTunnelController, ALL_FAKES,
)
