"""Initial portable NET-TRACE tables."""

from alembic import op

from backend.models import Base

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    Base.metadata.create_all(op.get_bind(), checkfirst=True)


def downgrade():
    Base.metadata.drop_all(op.get_bind())
