from __future__ import annotations

from dataclasses import replace

import pytest

from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import WorkspaceSafetyError
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore


def test_reservation_transitions_and_releases_only_its_attached_workspace(tmp_path) -> None:
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    reservation = store.reserve("verification_1", "runtime_test")

    assert store._reservations[reservation.reservation_id][1] == "RESERVED"
    store.prepare_reserved(reservation)
    assert store._reservations[reservation.reservation_id][1] == "PREPARED"
    store.attach_reservation(reservation, "sbx_1")
    assert store._reservations[reservation.reservation_id][1] == "ATTACHED:sbx_1"

    unrelated = store.reserve("verification_2", "runtime_test")
    store.prepare_reserved(unrelated)
    store.release_attached_reservation(
        reservation.reservation_id, reservation.workspace_id, "sbx_1"
    )

    assert store._reservations[reservation.reservation_id][1] == "RELEASED"
    assert not (tmp_path / "workspaces" / str(reservation.workspace_id)).exists()
    assert (tmp_path / "workspaces" / str(unrelated.workspace_id)).exists()
    with pytest.raises(WorkspaceSafetyError):
        store.attach_reservation(reservation, "sbx_2")


def test_reservation_rejects_forgery_mutations_and_invalid_attachment_states(tmp_path) -> None:
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    reservation = store.reserve("verification_1", "runtime_test")
    forged = replace(reservation, reservation_id="wrs_forged")

    with pytest.raises(WorkspaceSafetyError):
        store.prepare_reserved(forged)
    with pytest.raises(WorkspaceSafetyError):
        store.attach_reservation(reservation, "sbx_1")

    store.prepare_reserved(reservation)
    for altered in (
        replace(reservation, workspace_id=WorkspaceIdentifier("wsp_other")),
        replace(reservation, owner_id="verification_2"),
        replace(reservation, purpose="other_test"),
        replace(reservation, version=2),
    ):
        with pytest.raises(WorkspaceSafetyError):
            store.validate_reservation(altered, altered.owner_id, altered.purpose)

    store.attach_reservation(reservation, "sbx_1")
    with pytest.raises(WorkspaceSafetyError):
        store.attach_reservation(reservation, "sbx_2")
    with pytest.raises(WorkspaceSafetyError):
        store.release_attached_reservation(
            reservation.reservation_id, reservation.workspace_id, "sbx_2"
        )
    store.release_attached_reservation(
        reservation.reservation_id, reservation.workspace_id, "sbx_1"
    )
    with pytest.raises(WorkspaceSafetyError):
        store.release_attached_reservation(
            reservation.reservation_id, reservation.workspace_id, "sbx_1"
        )
