import secrets
import pytest
from paillier_agg import Cloud, Gateway, Sensor


def setup(k=5, auth=False, bits=1024):
    cloud = Cloud(bits); gw = Gateway(cloud.pub); ss = []
    for i in range(k):
        mk = secrets.token_bytes(32) if auth else None
        if auth: cloud.enroll(i, mk)
        ss.append(Sensor(i, cloud.pub, mk))
    return cloud, gw, ss


def test_sum_correct():
    cloud, gw, ss = setup()
    ms = [3, 14, 15, 92, 65]
    cts = [s.report(m, 0)[0] for s, m in zip(ss, ms)]
    assert cloud.decrypt_sum(gw.aggregate(cts)) == sum(ms)


def test_probabilistic():
    _, _, ss = setup(1)
    assert ss[0].report(7, 0)[0] != ss[0].report(7, 0)[0]


def test_out_of_range():
    _, _, ss = setup(1)
    with pytest.raises(ValueError):
        ss[0].report(-1, 0)


def test_malleability_is_real_without_auth():
    """Documents the weakness: a gateway can shift the sum undetected."""
    cloud, gw, ss = setup()
    ms = [1, 2, 3, 4, 5]
    cts = [s.report(m, 0)[0] for s, m in zip(ss, ms)]
    forged = (gw.aggregate(cts) * pow(cloud.pub.g, 100, cloud.pub.nsquare)) % cloud.pub.nsquare
    assert cloud.decrypt_sum(forged) == sum(ms) + 100


def test_auth_ok():
    cloud, gw, ss = setup(auth=True)
    ms = [10, 20, 30, 40, 50]
    items = {s.id: s.report(m, 0) for s, m in zip(ss, ms)}
    agg = gw.aggregate([c for c, _ in items.values()])
    assert cloud.verify_and_decrypt(0, agg, items) == sum(ms)


def test_auth_detects_forged_aggregate():
    cloud, gw, ss = setup(auth=True)
    items = {s.id: s.report(1, 0) for s in ss}
    agg = gw.aggregate([c for c, _ in items.values()])
    forged = (agg * pow(cloud.pub.g, 100, cloud.pub.nsquare)) % cloud.pub.nsquare
    with pytest.raises(ValueError):
        cloud.verify_and_decrypt(0, forged, items)


def test_auth_detects_modified_ciphertext():
    cloud, gw, ss = setup(auth=True)
    items = {s.id: s.report(1, 0) for s in ss}
    c, t = items[0]; items[0] = ((c * cloud.pub.g) % cloud.pub.nsquare, t)
    agg = gw.aggregate([c for c, _ in items.values()])
    with pytest.raises(ValueError):
        cloud.verify_and_decrypt(0, agg, items)


def test_auth_detects_replay():
    cloud, gw, ss = setup(auth=True)
    items = {s.id: s.report(1, 0) for s in ss}
    agg = gw.aggregate([c for c, _ in items.values()])
    cloud.verify_and_decrypt(0, agg, items)
    with pytest.raises(ValueError):
        cloud.verify_and_decrypt(0, agg, items)
