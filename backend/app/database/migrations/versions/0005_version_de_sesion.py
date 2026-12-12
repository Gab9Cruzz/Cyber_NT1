"""version de sesion de usuario

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-11 12:00:00

Cada token lleva la versión de sesión del usuario; cambiar la contraseña la incrementa y deja
inválidos todos los tokens emitidos antes (SECURITY.md).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(
            sa.Column("token_version", sa.Integer(), nullable=False, server_default="0")
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("token_version")
