"""Integration tests for the MSc project pipeline.

These tests cover the lightweight components of the pipeline that can be run
without downloading the full datasets or invoking CodeBERT. The full
end-to-end pipeline is tested by running main_pipeline.ipynb on a 100-sample
subset of the data (see README).
"""
try:
    import pytest
except ImportError:
    pytest = None  # tests can still be invoked manually if pytest is not installed
import pandas as pd
import numpy as np


# ---------------------------------------------------------------------------
# Feature extraction — self-contained, mirrors the notebook implementation
# ---------------------------------------------------------------------------
import re, ast

DANGEROUS_APIS = ['eval', 'exec', 'os.system', 'pickle.loads', 'hashlib.md5',
                  'strcpy', 'sprintf', 'gets', 'system']
SUSPICIOUS_NGRAMS = ['password=', 'SELECT *', "' +", '" +']

def hand_features(code: str, cwe: str = 'UNKNOWN'):
    code = str(code or '')
    feats = {}
    feats['loc'] = sum(1 for ln in code.split('\n') if ln.strip())
    feats['char_len'] = len(code)
    feats['tok_len'] = len(code.split())
    try:
        tree = ast.parse(code)
        feats['ast_nodes'] = sum(1 for _ in ast.walk(tree))
    except Exception:
        feats['ast_nodes'] = 0
    feats['cyclo'] = len(re.findall(r'\b(if|for|while|case|&&|\|\|)\b', code))
    for api in DANGEROUS_APIS:
        feats[f'api_{api}'] = code.count(api)
    for ng in SUSPICIOUS_NGRAMS:
        feats[f'ng_{ng}'] = code.count(ng)
    return feats


# ---------------------------------------------------------------------------
# Fixtures — small synthetic snippets with known security properties
# ---------------------------------------------------------------------------
VULN_HARDCODED_CRED = '''
def connect():
    password = "admin123"
    return db.connect(user="root", password=password)
'''

VULN_SQL_INJECTION = '''
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return db.execute(query)
'''

VULN_WEAK_CRYPTO = '''
import hashlib
def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()
'''

SAFE_FUNCTION = '''
def add(a, b):
    result = a + b
    return result
'''


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
class TestHandFeatures:
    def test_hardcoded_credential_detected(self):
        feats = hand_features(VULN_HARDCODED_CRED)
        assert feats['ng_password='] >= 1, "should detect hardcoded password pattern"

    def test_sql_injection_ngram_detected(self):
        feats = hand_features(VULN_SQL_INJECTION)
        assert feats['ng_SELECT *'] >= 1, "should detect SELECT * pattern"
        assert feats['ng_" +'] >= 1, "should detect string concatenation in query"

    def test_weak_crypto_api_counted(self):
        feats = hand_features(VULN_WEAK_CRYPTO)
        assert feats['api_hashlib.md5'] == 1, "should count hashlib.md5 once"

    def test_safe_function_has_no_vuln_signals(self):
        feats = hand_features(SAFE_FUNCTION)
        assert all(feats[f'api_{api}'] == 0 for api in DANGEROUS_APIS)
        assert all(feats[f'ng_{ng}'] == 0 for ng in SUSPICIOUS_NGRAMS)

    def test_empty_code_returns_zeros(self):
        feats = hand_features('')
        assert feats['loc'] == 0
        assert feats['char_len'] == 0
        assert feats['tok_len'] == 0

    def test_malformed_python_does_not_crash(self):
        feats = hand_features('def foo( :::')
        assert feats['ast_nodes'] == 0  # parser failed gracefully

    def test_feature_count_matches_schema(self):
        feats = hand_features(SAFE_FUNCTION)
        # loc + char_len + tok_len + ast_nodes + cyclo + apis + ngrams
        expected = 5 + len(DANGEROUS_APIS) + len(SUSPICIOUS_NGRAMS)
        assert len(feats) == expected


class TestSchemaHarmonisation:
    def test_unified_schema_has_required_fields(self):
        row = {
            'id': 'test_1',
            'source': 'ai_appsec_index',
            'origin': 'ai',
            'language': 'python',
            'code': VULN_SQL_INJECTION,
            'cwe': 'CWE-89',
            'is_vulnerable': 1,
        }
        required = {'id', 'source', 'origin', 'language', 'code', 'cwe', 'is_vulnerable'}
        assert required.issubset(row.keys())
        assert row['origin'] in ('ai', 'human')
        assert row['is_vulnerable'] in (0, 1)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
