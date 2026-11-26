import { api } from './apiSlice'
import type { AgentCapabilities, AgentJobResultResponse } from './agentScanTypes'

const agentScanApi = api.injectEndpoints({
  endpoints: (build) => ({
    getAgentCapabilities: build.query<AgentCapabilities, string>({
      query: (id) => `/connector-agents/${id}/capabilities`,
      providesTags: ['Connectors'],
    }),
    getAgentJobResult: build.query<AgentJobResultResponse, { id: string; jobId: string }>({
      query: ({ id, jobId }) => `/connector-agents/${id}/jobs/${jobId}/result`,
      providesTags: ['Connectors'],
    }),
  }),
})
export const { useGetAgentCapabilitiesQuery, useGetAgentJobResultQuery } = agentScanApi
