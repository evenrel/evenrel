-- +goose Up
CREATE INDEX invoice_audit_delivery_request ON invoice_audit_deliveries(request_id, id);
