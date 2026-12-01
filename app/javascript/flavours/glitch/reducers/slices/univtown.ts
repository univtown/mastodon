import { createSlice } from '@reduxjs/toolkit';

import { apiGetUnivtownUniversities } from '@/flavours/glitch/api/univtown';
import type { ApiUnivtownUniversityJSON } from '@/flavours/glitch/api_types/univtown';
import { createAppAsyncThunk } from '@/flavours/glitch/store/typed_functions';
import {
  normalizeHostKey,
  safeDecodeIDNAHost,
} from '@/flavours/glitch/utils/univtown';

export interface UnivtownState {
  universities: {
    byHost: Record<string, ApiUnivtownUniversityJSON>;
    loading: boolean;
    loaded: boolean;
  };
}

const initialState: UnivtownState = {
  universities: {
    byHost: {},
    loading: false,
    loaded: false,
  },
};

export const fetchUnivtownUniversities = createAppAsyncThunk<
  ApiUnivtownUniversityJSON[],
  undefined
>(
  'univtown/fetchUniversities',
  async (_, { rejectWithValue }) => {
    try {
      const response = await apiGetUnivtownUniversities();
      return Array.isArray(response.universities) ? response.universities : [];
    } catch (error) {
      return rejectWithValue({ error, skipAlert: true });
    }
  },
  {
    condition: (_, { getState }) =>
      !getState().univtown.universities.loading &&
      !getState().univtown.universities.loaded,
  },
);

const univtownSlice = createSlice({
  name: 'univtown',
  initialState,
  reducers: {},
  extraReducers(builder) {
    builder.addCase(fetchUnivtownUniversities.pending, (state) => {
      state.universities.loading = true;
    });
    builder.addCase(fetchUnivtownUniversities.fulfilled, (state, action) => {
      const byHost: Record<string, ApiUnivtownUniversityJSON> = {};
      for (const item of action.payload) {
        const normalizedHost = normalizeHostKey(item.host);
        if (!normalizedHost) {
          continue;
        }
        byHost[normalizedHost] = item;
        const decodedHost = safeDecodeIDNAHost(normalizedHost);
        if (decodedHost) {
          byHost[decodedHost] = item;
        }
      }

      state.universities.byHost = byHost;
      state.universities.loading = false;
      state.universities.loaded = Object.keys(byHost).length > 0;
    });
    builder.addCase(fetchUnivtownUniversities.rejected, (state) => {
      state.universities.loading = false;
    });
  },
});

export const univtown = univtownSlice.reducer;
