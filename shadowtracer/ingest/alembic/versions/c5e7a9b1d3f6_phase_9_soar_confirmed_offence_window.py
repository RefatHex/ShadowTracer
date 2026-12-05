"""phase 9 follow-up C: SOAR prior-confirmed-offence look-back window

soar_tenant_settings gains confirmed_offence_window_seconds (default 30 days). A new gate signal
"prior_confirmed_offence" counts previous block_ip actions on the SAME ip that a HUMAN approved,
that executed and were not undone, on incidents not later marked false_positive, within this window -
so a returning attacker auto-blocks on rule_match + prior_confirmed_offence without a lab IOC.
Auto-executed blocks deliberately do NOT count (a mistake can't keep re-arming itself).
"""
from typing import Sequence, Union

from alembic import op
from sqlalchemy import text

revision: str = 'c5e7a9b1d3f6'
down_revision: Union[str, Sequence[str], None] = 'a7c9e1f3b5d8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.get_bind().execute(text(
        "ALTER TABLE soar_tenant_settings "
        "ADD COLUMN confirmed_offence_window_seconds integer NOT NULL DEFAULT 2592000"))


def downgrade() -> None:
    op.get_bind().execute(text(
        "ALTER TABLE soar_tenant_settings DROP COLUMN IF EXISTS confirmed_offence_window_seconds"))
