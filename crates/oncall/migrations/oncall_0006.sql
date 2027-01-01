ALTER TABLE oncall_notifications
    DROP CONSTRAINT oncall_notifications_outcome_check,
    ADD CONSTRAINT oncall_notifications_outcome_check CHECK (outcome IN ('sent', 'failed', 'folded'));
CREATE INDEX oncall_notifications_recent ON oncall_notifications (tenant, channel, at) WHERE outcome IN ('sent', 'folded');
