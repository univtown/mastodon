import { apiRequestGet } from 'flavours/glitch/api';
import type { ApiUnivtownUniversitiesResponseJSON } from 'flavours/glitch/api_types/univtown';

export const apiGetUnivtownUniversities = () =>
  apiRequestGet<ApiUnivtownUniversitiesResponseJSON>(
    'v1/univtown/universities',
  );
