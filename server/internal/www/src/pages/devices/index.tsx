import { Paper, Text, Title } from "@mantine/core";

export const DeviceList = () => (
    <>
        <Title order={2} c="white">Devices</Title>
        <Text c="dimmed" mb="lg">Devices registered with this server.</Text>
        <Paper withBorder radius="md" p="xl">
            <Text c="dimmed" ta="center">Device management isn't available in the API yet.</Text>
        </Paper>
    </>
);
