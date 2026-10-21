-- Enforcement de Multi-Tenancy e Políticas de RLS nas tabelas de evidência
ALTER TABLE verification_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_records FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION arkhe_assert_tenant()
RETURNS UUID AS $$
DECLARE
    v_tenant_id UUID;
BEGIN
    v_tenant_id := NULLIF(current_setting('app.tenant_id', true), '')::UUID;
    IF v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Violacao de isolamento: app.tenant_id nao definido na sessao.';
    END IF;
    RETURN v_tenant_id;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE POLICY tenant_isolation_policy ON verification_records
    AS RESTRICTIVE
    USING (tenant_id = arkhe_assert_tenant());
