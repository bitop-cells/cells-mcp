"""Type check the installed wheel, including the required generation and launch key."""
from bitop_cells import Cell, Client, Output, command_id, request_id


def use(client: Client, saved: str) -> Output:
    cell: Cell = client.recover(saved, size="nano", image="ubuntu", ttl=300)
    return client.exec(cell, "true", command_id=command_id())


def invalid(client: Client, cell: Cell) -> None:
    client.create()  # type: ignore[call-arg]
    client.create(request_id(), network="internet")  # type: ignore[call-arg]
    client.stop(cell.id)  # type: ignore[arg-type]
    client.exec(cell, "true")  # type: ignore[call-arg]
    cell.generation = 2  # type: ignore[misc]
