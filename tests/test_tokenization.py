"""AC1：tokenize/detokenize 契约、直查表无明文、密钥轮换后旧数据可解。"""
from __future__ import annotations

import pytest
from sqlalchemy import text

from app import tokenization


def test_roundtrip(db):
    tokenization.ensure_keyring(db)
    tok = tokenization.tokenize(db, pii_type="phone", value="13800138000", subject_id="s1",
                                city="北京", site="望京站")
    assert tok.startswith("tok_") and len(tok) == 36
    assert tokenization.detokenize(db, token=tok, actor="op1", role="operator", reason="回访") == "13800138000"


def test_db_has_no_plaintext(db):
    """直查表断言：token_map 任何存储列都不含明文。"""
    tokenization.ensure_keyring(db)
    secrets_ = ["13800138000", "110105199001010011", "王小明", "北京市海淀区中关村大街1号"]
    for i, v in enumerate(secrets_):
        tokenization.tokenize(db, pii_type=["phone", "id_card", "name", "address"][i], value=v,
                              subject_id=f"s{i}")
    db.commit()
    rows = db.execute(text(
        "SELECT token, pii_type, encrypted_value, subject_id, city, site FROM token_map"
    )).fetchall()
    assert len(rows) == 4
    for row in rows:
        for cell in row:
            for s in secrets_:
                assert s not in str(cell), f"明文泄漏: {cell}"


def test_key_rotation_old_data_still_decryptable(db):
    v1 = tokenization.ensure_keyring(db)
    tok_old = tokenization.tokenize(db, pii_type="phone", value="13800138000", subject_id="s-old")
    db.commit()

    v2 = tokenization.rotate_key(db)
    assert v2 == v1 + 1
    tok_new = tokenization.tokenize(db, pii_type="phone", value="13900139000", subject_id="s-new")
    db.commit()

    rows = db.execute(text("SELECT token, key_version FROM token_map ORDER BY id")).fetchall()
    versions = {r[0]: r[1] for r in rows}
    assert versions[tok_old] == v1 and versions[tok_new] == v2

    # 旧版本密钥仍保留在 keyring，旧密文仍可解
    assert tokenization.detokenize(db, token=tok_old, actor="op1", role="operator",
                                   reason="轮换后回查旧数据") == "13800138000"
    assert tokenization.detokenize(db, token=tok_new, actor="op1", role="operator",
                                   reason="新数据回查") == "13900139000"


def test_invalid_pii_type(db):
    with pytest.raises(ValueError):
        tokenization.tokenize(db, pii_type="unknown", value="x", subject_id="s")
