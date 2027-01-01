"""Jerarquía tipada de excepciones de dominio para RFirewall."""


class RFirewallError(Exception):
    """Excepción base del sistema RFirewall."""


class PrivilegesRequiredError(RFirewallError):
    """Se requieren privilegios de Administrador de Windows (UAC) para la operación."""


class FirewallExecutionError(RFirewallError):
    """Error al interactuar con el servicio de Firewall de Windows (netsh/powershell)."""


class ConfigStorageError(RFirewallError):
    """Error al leer o persistir la configuración JSON en disco."""


class RegistryScanError(RFirewallError):
    """Error al inspeccionar claves de instalación en el Registro de Windows."""


class OperationCancelledError(RFirewallError):
    """El cierre interrumpió la operación antes del siguiente paso de I/O."""


class InstanceCoordinationError(RFirewallError):
    """No se pudo establecer o liberar la exclusión segura entre procesos."""


class OperationDeadlineExceeded(FirewallExecutionError):
    """An operation exhausted its deadline; applied mutations require a fresh audit."""
