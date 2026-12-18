"""Domain evaluators. EVALUATORS maps each trusted check_id to its function."""
from . import access_control, filesystem_kernel, logging_auditing, network

EVALUATORS = {**network.CHECKS, **access_control.CHECKS, **filesystem_kernel.CHECKS, **logging_auditing.CHECKS}
