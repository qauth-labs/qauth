/**
 * TEST SUPPORT: the profile the fake realm answers ({@link FAKE_PROFILE}), apart from
 * `fake-account-realm.ts` because that needs Node and a test in the browser reads it too.
 * Erasable TypeScript only, for Node's type stripping.
 */

/** One field of a person's profile, as the account API answers it (`ProfileField`). */
export interface FakeProfileField {
  readonly name: string;
  readonly label: string;
  readonly help?: string;
  readonly type: string;
  readonly required: boolean;
  readonly editable: boolean;
  readonly verified: boolean;
  readonly minLength?: number;
  readonly maxLength: number;
  readonly format?: 'email' | 'url';
  readonly min?: string;
  readonly max?: string;
  readonly options?: readonly {
    readonly value: string;
    readonly label: string;
  }[];
  readonly value: string | null;
}

/** A person's profile, as the account API answers it (`Profile`). */
export interface FakeProfile {
  readonly fields: readonly FakeProfileField[];
  readonly groups: readonly { readonly id: string; readonly name: string }[];
}

/**
 * The profile a person has until a test or a change sets another: a field of
 * each type the person edits, two an admin edits, one the server verified,
 * and two groups.
 */
export const FAKE_PROFILE: FakeProfile = {
  fields: [
    {
      name: 'nickname',
      label: 'Nickname',
      help: 'What colleagues see beside your messages.',
      type: 'text',
      required: true,
      editable: true,
      verified: false,
      maxLength: 40,
      value: 'Ada',
    },
    {
      name: 'pronunciation',
      label: 'How to say your name',
      type: 'text',
      required: false,
      editable: true,
      verified: false,
      minLength: 2,
      maxLength: 60,
      value: null,
    },
    {
      name: 'website',
      label: 'Website',
      type: 'text',
      required: false,
      editable: true,
      verified: false,
      maxLength: 255,
      format: 'url',
      value: 'https://ada.example.com/',
    },
    {
      name: 'birthdate',
      label: 'Date of birth',
      help: 'Only your administrators see it.',
      type: 'date',
      required: false,
      editable: true,
      verified: false,
      maxLength: 255,
      min: '1900-01-01',
      max: '2012-12-31',
      value: '1985-12-10',
    },
    {
      name: 'office',
      label: 'Office',
      type: 'choice',
      required: true,
      editable: true,
      verified: false,
      maxLength: 255,
      options: [
        { value: 'london', label: 'London' },
        { value: 'turin', label: 'Turin' },
        { value: 'remote', label: 'Remote' },
      ],
      value: 'london',
    },
    {
      name: 'department',
      label: 'Department',
      type: 'text',
      required: false,
      editable: false,
      verified: false,
      maxLength: 255,
      value: 'Analytical engines',
    },
    {
      name: 'costCenter',
      label: 'Cost center',
      help: 'Where your travel is booked to.',
      type: 'text',
      required: false,
      editable: false,
      verified: false,
      maxLength: 255,
      value: null,
    },
    {
      name: 'nationality',
      label: 'Nationality',
      type: 'text',
      required: false,
      editable: false,
      verified: true,
      maxLength: 255,
      value: 'British',
    },
  ],
  groups: [
    { id: '5b0c7f0e-1f7a-4a55-9d53-0c7f3d1b2a10', name: 'Engineering' },
    { id: '5b0c7f0e-1f7a-4a55-9d53-0c7f3d1b2a11', name: 'Reading group' },
  ],
};
