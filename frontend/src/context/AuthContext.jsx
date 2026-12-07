import {
    createContext,
    useContext,
    useEffect,
    useState,
} from "react";

import { apiRequest } from "../services/api";



const AuthContext = createContext(null);

export function AuthProvider({ children }) {
    const [user, setUser] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        const verifyUser = async () => {
            const token = localStorage.getItem("loghub_token");

            if (!token) {
                setLoading(false);
                return;
            }

            try {
                const response = await apiRequest("/auth/me");
                setUser(response.user);
            } catch {
                localStorage.removeItem("loghub_token");
                setUser(null);
            } finally {
                setLoading(false);
            }
        };

        verifyUser();
    }, []);

    const login = async (email, password) => {
        const response = await apiRequest("/auth/login", {
            method: "POST",
            body: JSON.stringify({ email, password }),
        });

        localStorage.setItem("loghub_token", response.token);
        setUser(response.user);

        return response;
    };

    const signup = async (name, email, password) => {
        const response = await apiRequest("/auth/signup", {
            method: "POST",
            body: JSON.stringify({ name, email, password }),
        });

        localStorage.setItem("loghub_token", response.token);
        setUser(response.user);

        return response;
    };

    const logout = () => {
        localStorage.removeItem("loghub_token");
        localStorage.removeItem("loghub_user");
        setUser(null);
    };

    return (
        <AuthContext.Provider
            value={{ user, loading, login, signup, logout }}
        >
            {children}
        </AuthContext.Provider>
    );
}

export function useAuth() {
    return useContext(AuthContext);
}