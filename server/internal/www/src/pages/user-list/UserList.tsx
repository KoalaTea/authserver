import { useEffect, useState } from "react";
import { gql, useMutation, useQuery } from "@apollo/client";
import { useDebouncedValue } from "@mantine/hooks";
import {
    ActionIcon, Alert, Avatar, Badge, Button, Group, Loader, Menu, Paper,
    SegmentedControl, Table, Text, TextInput, Title,
} from "@mantine/core";
import { User } from "../../types";
import { DotsIcon, SearchIcon } from "../../components/icons";

const PAGE_SIZE = 25;

const GET_USERS = gql`
    query GetUsers($first: Int, $after: Cursor, $where: UserWhereInput) {
        users(first: $first, after: $after, where: $where) {
            totalCount
            pageInfo {
                hasNextPage
                endCursor
            }
            edges {
                node {
                    id
                    name
                    isactivated
                }
            }
        }
    }
`;

const SET_ACTIVATED = gql`
    mutation SetUserActivated($id: ID!, $isactivated: Boolean!) {
        updateUser(id: $id, input: { isactivated: $isactivated }) {
            id
            isactivated
        }
    }
`;

type StatusFilter = "all" | "active" | "inactive";

export const UserList = () => {
    const [search, setSearch] = useState("");
    const [debouncedSearch] = useDebouncedValue(search.trim(), 250);
    const [status, setStatus] = useState<StatusFilter>("all");
    // cursors[i] is the `after` cursor that loads page i; page 0 starts at null.
    const [cursors, setCursors] = useState<(string | null)[]>([null]);
    const page = cursors.length - 1;

    useEffect(() => setCursors([null]), [debouncedSearch, status]);

    const where: Record<string, unknown> = {};
    if (debouncedSearch) where.nameContainsFold = debouncedSearch;
    if (status !== "all") where.isactivated = status === "active";

    const { loading, error, data, previousData } = useQuery(GET_USERS, {
        variables: { first: PAGE_SIZE, after: cursors[page], where },
    });
    const [setActivated] = useMutation(SET_ACTIVATED);

    const conn = (data ?? previousData)?.users;
    const users: User[] = conn?.edges?.map((e: { node: User }) => e.node) ?? [];
    const total: number = conn?.totalCount ?? 0;
    const start = total === 0 ? 0 : page * PAGE_SIZE + 1;
    const end = page * PAGE_SIZE + users.length;

    const rows = users.map((user) => (
        <Table.Tr key={user.id}>
            <Table.Td>
                <Group gap="sm" wrap="nowrap">
                    <Avatar name={user.name} color="initials" size="md" />
                    <Text c="white">{user.name}</Text>
                </Group>
            </Table.Td>
            <Table.Td>
                <Text ff="monospace" size="xs" c="dimmed">#{user.id}</Text>
            </Table.Td>
            <Table.Td>
                <Badge variant="light" color={user.isactivated ? "green" : "red"} leftSection="●" radius="xl" tt="none" fw={500}>
                    {user.isactivated ? "Active" : "Inactive"}
                </Badge>
            </Table.Td>
            <Table.Td ta="right">
                <Menu position="bottom-end" withinPortal>
                    <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${user.name}`}>
                            <DotsIcon />
                        </ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                        <Menu.Item
                            color={user.isactivated ? "red" : undefined}
                            onClick={() => setActivated({ variables: { id: user.id, isactivated: !user.isactivated } })}
                        >
                            {user.isactivated ? "Deactivate" : "Activate"}
                        </Menu.Item>
                    </Menu.Dropdown>
                </Menu>
            </Table.Td>
        </Table.Tr>
    ));

    return (
        <>
            <Title order={2} c="white">Users</Title>
            <Text c="dimmed" mb="lg">Accounts that can authenticate against this server.</Text>

            <Group mb="md" gap="sm">
                <TextInput
                    placeholder="Search by name…"
                    leftSection={<SearchIcon />}
                    value={search}
                    onChange={(e) => setSearch(e.currentTarget.value)}
                    rightSection={loading ? <Loader size="xs" /> : null}
                    style={{ flex: 1, maxWidth: 340 }}
                />
                <SegmentedControl
                    value={status}
                    onChange={(v) => setStatus(v as StatusFilter)}
                    data={[
                        { label: "All", value: "all" },
                        { label: "Active", value: "active" },
                        { label: "Inactive", value: "inactive" },
                    ]}
                />
            </Group>

            {error && <Alert color="red" mb="md" title="Could not load users">{error.message}</Alert>}

            <Paper withBorder radius="md" style={{ overflow: "hidden" }}>
                <Table highlightOnHover verticalSpacing="sm" horizontalSpacing="md">
                    <Table.Thead bg="dark.8">
                        <Table.Tr>
                            <Table.Th>User</Table.Th>
                            <Table.Th>ID</Table.Th>
                            <Table.Th>Status</Table.Th>
                            <Table.Th />
                        </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                        {rows.length > 0 ? rows : (
                            <Table.Tr>
                                <Table.Td colSpan={4}>
                                    <Text c="dimmed" ta="center" py="lg">
                                        {loading && !conn ? <Loader size="sm" /> : error ? "—" : "No users match these filters."}
                                    </Text>
                                </Table.Td>
                            </Table.Tr>
                        )}
                    </Table.Tbody>
                </Table>
                <Group justify="space-between" px="md" py="sm" style={{ borderTop: "1px solid var(--mantine-color-dark-5)" }}>
                    <Text size="sm" c="dimmed">Showing {start}–{end} of {total}</Text>
                    <Group gap="xs">
                        <Button size="xs" variant="default" disabled={page === 0}
                            onClick={() => setCursors((c) => c.slice(0, -1))}>
                            Previous
                        </Button>
                        <Button size="xs" variant="default" disabled={!conn?.pageInfo?.hasNextPage}
                            onClick={() => setCursors((c) => [...c, conn.pageInfo.endCursor])}>
                            Next
                        </Button>
                    </Group>
                </Group>
            </Paper>
        </>
    );
};
