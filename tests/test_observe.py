from golem.observe import Element


def test_element_output_preserves_actionable_state():
    element = Element(
        idx=2,
        cls="android.widget.Button",
        text="Send",
        resource_id="send",
        content_desc="Send message",
        bounds=(10, 20, 50, 80),
        clickable=True,
        scrollable=False,
        editable=False,
        checked=False,
        enabled=False,
    )

    assert "unchecked" in element.short
    assert "disabled" in element.short
    assert element.to_dict() == {
        "index": 2,
        "class": "android.widget.Button",
        "text": "Send",
        "resource_id": "send",
        "content_description": "Send message",
        "bounds": [10, 20, 50, 80],
        "center": [30, 50],
        "clickable": True,
        "scrollable": False,
        "editable": False,
        "checked": False,
        "enabled": False,
    }
