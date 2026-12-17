import pytest

from originguard import Guard, PolicyError


@pytest.mark.parametrize(
    "tool",
    [
        {},  # no decision and no targets
        {"decision": "maybe"},
        {"targets": {"to": "phone"}},
        {"targets": {"to": "email"}, "otherwise": "allow"},
        {"targets": {"to": "email"}, "decision": "allow"},
        {"targets": {"to": "email"}, "data": ["to"]},
        {"decision": "allow", "trusted": ["x"]},
        {"decision": "allow", "reads": "sometimes"},
        {"decision": "allow", "data": "body"},
        {"decison": "allow"},  # typo
        {"decision": "allow", "notes": "harmless"},
    ],
)
def test_unclear_policy_is_an_error(tool):
    with pytest.raises(PolicyError):
        Guard({"tools": {"send": tool}})


def test_broken_toml_is_an_error(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text("[tools.send")
    with pytest.raises(PolicyError):
        Guard(path)


def test_unlisted_tool_cannot_be_wrapped():
    with pytest.raises(PolicyError, match="not in the policy"):
        Guard({"tools": {}}).protect(lambda: None, name="send")


def test_forgotten_argument_is_caught_at_start_up():
    def send(to, bcc): ...

    with pytest.raises(PolicyError, match="bcc"):
        Guard({"tools": {"send": {"targets": {"to": "email"}}}}).protect(send)


def test_target_that_does_not_exist_is_caught():
    def send(to): ...

    policy = {"tools": {"send": {"targets": {"to": "email", "cc": "email"}}}}
    with pytest.raises(PolicyError, match="cc"):
        Guard(policy).protect(send)


def test_star_args_are_refused():
    def send(*to): ...

    with pytest.raises(PolicyError, match="args"):
        Guard({"tools": {"send": {"decision": "allow"}}}).protect(send)
