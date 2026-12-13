import './App.css'
import { ExamplePage } from './pages/example';
import { UserList } from './pages/user-list';
import { InactiveUserList } from './pages/inactive-user-list';
import { DeviceList } from './pages/devices';
import { AppLayout } from './components/AppLayout';
import { createBrowserRouter, Navigate, RouterProvider } from "react-router";
// Import styles of packages that you've installed.
// All packages except `@mantine/hooks` require styles imports
import '@mantine/core/styles.css';

import { createTheme, MantineProvider } from '@mantine/core';
import { AuthorizationContextProvider } from './context/AuthorizationContext';

const theme = createTheme({
  primaryColor: 'blue',
  defaultRadius: 'md',
});

const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    children: [
      { index: true, element: <Navigate to="/users" replace /> },
      { path: "users", element: <UserList /> },
      { path: "devices", element: <DeviceList /> },
      { path: "inactive-users", element: <InactiveUserList /> },
      { path: "example", element: <ExamplePage /> },
    ],
  },
])

function App() {
  return (
    <MantineProvider theme={theme} defaultColorScheme="dark">
      <AuthorizationContextProvider>
        <RouterProvider router={router} />
      </AuthorizationContextProvider>
    </MantineProvider>
  )
}

export default App
