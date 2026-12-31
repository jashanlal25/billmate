"""add mobile offline sync operation ledger

Revision ID: c8d9e0f1a2b3
Revises: f7a8b9c0d1e2
Create Date: 2026-12-31 15:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = 'c8d9e0f1a2b3'
down_revision = 'f7a8b9c0d1e2'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'mobile_sync_operations',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(),
                  sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('device_id', sa.String(length=64), nullable=False),
        sa.Column('operation_id', sa.String(length=64), nullable=False),
        sa.Column('device_sequence', sa.Integer(), nullable=False),
        sa.Column('operation_type', sa.String(length=30), nullable=False),
        sa.Column('payload_hash', sa.String(length=64), nullable=False),
        sa.Column('payload', sa.JSON(none_as_null=True), nullable=False),
        sa.Column('event_at', sa.DateTime(), nullable=False),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.Column('committed_at', sa.DateTime(), nullable=True),
        sa.Column('status', sa.String(length=20), nullable=False, server_default='received'),
        sa.Column('invoice_id', sa.Integer(), sa.ForeignKey('invoices.id'), nullable=True),
        sa.Column('result', sa.JSON(none_as_null=True), nullable=True),
        sa.Column('conflict', sa.JSON(none_as_null=True), nullable=True),
        sa.UniqueConstraint('user_id', 'operation_id',
                            name='uq_mobile_sync_user_operation'),
        sa.UniqueConstraint('user_id', 'device_id', 'device_sequence',
                            name='uq_mobile_sync_device_sequence'),
    )
    op.create_index('ix_mobile_sync_operations_user_id',
                    'mobile_sync_operations', ['user_id'])
    op.create_index('ix_mobile_sync_user_status',
                    'mobile_sync_operations', ['user_id', 'status'])


def downgrade():
    op.drop_index('ix_mobile_sync_user_status', table_name='mobile_sync_operations')
    op.drop_index('ix_mobile_sync_operations_user_id', table_name='mobile_sync_operations')
    op.drop_table('mobile_sync_operations')
