from src.core.events import EventBus

def test_multiple_event():
    bus = EventBus()
    received1 = []
    received2 = []

    bus.subscribe("EntryAdded", lambda data: received1.append(data))
    bus.subscribe("EntryAdded", lambda data: received2.append(data))

    bus.publish("EntryAdded", {"id": 42, "title": "test"})

    assert len(received1) == 1
    assert len(received2) == 1
    assert received1[0]["id"] == 42


def test_bound_handler_can_be_unsubscribed():
    bus = EventBus()

    class Handler:
        def __init__(self):
            self.calls = 0

        def receive(self, payload):
            self.calls += 1

    handler = Handler()
    bus.subscribe("TestEvent", handler.receive)
    bus.unsubscribe("TestEvent", handler.receive)
    bus.publish("TestEvent")
    bus.close()
    assert handler.calls == 0
