from buffer import DiskBuffer


def test_batches_come_back_oldest_first(tmp_path):
    buffer = DiskBuffer(tmp_path)
    buffer.save([{"flow_id": "first"}])
    buffer.save([{"flow_id": "second"}, {"flow_id": "third"}])

    files = buffer.files()
    assert buffer.load(files[0]) == [{"flow_id": "first"}]
    assert buffer.count_flows() == 3

    buffer.remove(files[0])
    assert buffer.count_flows() == 2
