import { useContext } from "react";
import { Link, Outlet, useLocation } from "react-router";
import { AppShell, Avatar, Box, Group, NavLink, Stack, Text, ThemeIcon } from "@mantine/core";
import { AuthorizationContext } from "../context/AuthorizationContext";
import { DevicesIcon, ShieldIcon, UsersIcon } from "./icons";

const navItems = [
    { to: "/users", label: "Users", icon: UsersIcon },
    { to: "/devices", label: "Devices", icon: DevicesIcon },
];

export const AppLayout = () => {
    const { pathname } = useLocation();
    const { data } = useContext(AuthorizationContext);
    const me = data?.me;

    return (
        <AppShell navbar={{ width: 240, breakpoint: "sm" }} padding="xl">
            <AppShell.Navbar p="sm">
                <AppShell.Section>
                    <Group gap="sm" px="xs" pt={4} pb="lg">
                        <ThemeIcon variant="gradient" gradient={{ from: "blue", to: "violet", deg: 135 }} radius="md">
                            <ShieldIcon size={16} />
                        </ThemeIcon>
                        <Text fw={600} c="white">Authserver</Text>
                    </Group>
                </AppShell.Section>

                <AppShell.Section grow>
                    <Text size="xs" tt="uppercase" fw={500} c="dimmed" px="sm" pb={6} style={{ letterSpacing: ".06em" }}>
                        Manage
                    </Text>
                    <Stack gap={2}>
                        {navItems.map(({ to, label, icon: Icon }) => (
                            <NavLink
                                key={to}
                                component={Link}
                                to={to}
                                label={label}
                                leftSection={<Icon size={18} />}
                                active={pathname.startsWith(to)}
                                variant="light"
                                style={{ borderRadius: "var(--mantine-radius-sm)" }}
                            />
                        ))}
                    </Stack>
                </AppShell.Section>

                {me && (
                    <AppShell.Section pt="sm" style={{ borderTop: "1px solid var(--mantine-color-dark-5)" }}>
                        <Group gap="sm" px="xs">
                            <Avatar name={me.name} color="initials" size="sm" />
                            <Box style={{ minWidth: 0 }}>
                                <Text size="xs" c="dimmed">Signed in as</Text>
                                <Text size="sm" truncate>{me.name}</Text>
                            </Box>
                        </Group>
                    </AppShell.Section>
                )}
            </AppShell.Navbar>

            <AppShell.Main>
                <Outlet />
            </AppShell.Main>
        </AppShell>
    );
};
