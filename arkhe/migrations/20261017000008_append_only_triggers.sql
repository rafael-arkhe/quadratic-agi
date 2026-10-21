-- Enforcement de imutabilidade estrita (append-only) via Trigger
CREATE OR REPLACE FUNCTION arkhe_prevent_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Operacao invalida: tabelas de evidencia do Arkhe sao estritamente append-only (violacao do WormGraph).';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_prevent_update_delete
BEFORE UPDATE OR DELETE ON verification_records
FOR EACH ROW EXECUTE FUNCTION arkhe_prevent_mutation();
