import { useQuery } from '@tanstack/react-query';
import { api } from '../services/api';

export const useHealth = () =>
  useQuery({ queryKey: ['health'], queryFn: api.health, refetchInterval: 60_000, retry: 1 });
