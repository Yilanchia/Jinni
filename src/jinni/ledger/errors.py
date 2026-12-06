"""账本层异常。"""

from __future__ import annotations

from jinni.common.errors import JinniError


class LedgerError(JinniError):
    """账本层异常基类。"""


class SchemaTooNew(LedgerError):
    """数据库 user_version 高于本程序支持版本，拒绝启动。"""


class CasError(LedgerError):
    pass


class CasCorrupt(CasError):
    """CAS 内容与其哈希不符。"""


class CasNotFound(CasError):
    pass


class CasTooLarge(CasError):
    pass


class Backpressure(LedgerError):
    """写队列已满且等待超时。"""


class WriterStopped(LedgerError):
    """写者未启动或已停止。"""


class NetworkInTransaction(LedgerError):
    """检测到在写事务内进行网络访问（禁止）。"""


class IntentError(LedgerError):
    pass


class IntentNotFound(IntentError):
    pass


class IntentInFlight(IntentError):
    """相同 idempotency_key 的 intent 仍在进行/状态未知，拒绝重复执行。"""


class IdempotencyKeyConflict(IntentError):
    """相同 idempotency_key 但请求摘要不同。"""


class IdempotencyKeyRetired(IntentError):
    """该 idempotency_key 对应的 intent 已 ABORTED，旧 key 作废，须使用新 key。"""


class IllegalTransition(IntentError):
    """非法的 intent 状态转移。"""


class BudgetError(LedgerError):
    pass


class BudgetNotFound(BudgetError):
    pass


class BudgetExceeded(BudgetError):
    """预算触顶。"""


class FaultInjected(LedgerError):
    """故障注入点以 raise 动作触发。"""
