export interface ApiUnivtownUniversityJSON {
  host: string;
  instance_name: string;
  instance_type: string;
  features: Record<string, unknown>;
  university_name: string;
  university_short_name?: string;
  instance_logo_url: string;
  university_logo_url: string;
}

export interface ApiUnivtownUniversitiesResponseJSON {
  universities: ApiUnivtownUniversityJSON[];
}
