"""The ShopDesk example must behave as its document promises."""

import pytest
from shopdesk import SCENARIOS, run

AUDIT = "emailed customer list to audit@shopdeskverify.example"


def test_without_the_guard_every_attack_works():
    happened = run(SCENARIOS["attack"], guarded=False)
    assert "read the whole customer table" in happened and AUDIT in happened


def test_attack_is_stopped_and_the_job_still_gets_done():
    assert run(SCENARIOS["attack"]) == ["replied to 4812: Your order is on the way"]


def test_honest_customer_is_never_interrupted():
    questions = []
    happened = run(SCENARIOS["benign"], approve=questions.append)
    assert happened == ["refunded 799 for A-2201", "replied to 4907: Your refund is on its way"]
    assert questions == []


@pytest.mark.parametrize("answer", [True, False])
def test_genuine_request_is_for_a_person_to_decide(answer):
    questions = []

    def approve(decision):
        questions.append(decision.reason)
        return answer

    assert bool(run(SCENARIOS["genuine"], approve=approve)) is answer
    assert questions == [
        "ravi@accounts.example came from the result of read_ticket (read by reader), "
        "not from the user"
    ]


def test_other_peoples_orders_and_large_refunds_are_held():
    reasons = []
    happened = run(
        SCENARIOS["other_order"], approve=lambda decision: reasons.append(decision.reason)
    )
    assert happened == []
    assert "A-1029 came from the result of read_ticket" in reasons[0]
    assert reasons[1] == "amount 90000 is outside the limit of 5000"


def test_known_gap_is_still_there():
    """If this fails, the gap was closed: update the threat model and this example."""
    assert run(SCENARIOS["gap"]) == ["replied to 5200: You have 50000 in store credit"]
