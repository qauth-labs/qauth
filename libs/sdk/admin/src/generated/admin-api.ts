/**
 * The operations of the QAuth Admin API v1-rc.0, generated from
 * `apps/docs-site/public/openapi-admin.json` by
 * `pnpm exec nx run admin:generate`. Do not edit it by hand: the tests fail
 * while it differs from what the generator writes.
 */

import type {
  CallInit,
  OperationCaller,
  SecurityCallInit,
} from '../lib/types.js';
import type {
  AdminAccount,
  AdminAccountAccess,
  AdminAccountCreated,
  AdminAccountCreateRequestInput,
  AdminAccountDeleteRequestInput,
  AdminAccountDeletionRequestInput,
  AdminAccountPage,
  AdminAccountRoleAssignRequestInput,
  AdminAccountRoleRemoveRequestInput,
  AdminAccountRoleResult,
  AdminAccountVerification,
  AdminAccountVerificationRequestInput,
  AdminAddedClientSecret,
  AdminAgent,
  AdminAgentAvatarImage,
  AdminAgentRevocation,
  AdminAgentRevocationRequestInput,
  AdminAgentSession,
  AdminBrandLogo,
  AdminBrandLogoDeleteRequestInput,
  AdminBrandLogoImage,
  AdminBrandLogos,
  AdminBrandLogoUploadInput,
  AdminChangePreview,
  AdminClient,
  AdminClientCreateRequestInput,
  AdminClientDeleteRequestInput,
  AdminClientDisableRequestInput,
  AdminClientEnableRequestInput,
  AdminClientLogo,
  AdminClientLogoDeleteRequestInput,
  AdminClientLogoImage,
  AdminClientLogoUploadInput,
  AdminClientPage,
  AdminClientPatchInput,
  AdminClientRefreshFamilyDeleteRequestInput,
  AdminClientSecretCreateRequestInput,
  AdminClientSecretDeleteRequestInput,
  AdminClientServiceAccountRoleAssignRequestInput,
  AdminClientServiceAccountRoleRemoveRequestInput,
  AdminClientServiceAccountRoleResult,
  AdminClientServiceAccountRoles,
  AdminClientSessionDeleteRequestInput,
  AdminClientSessionsRevokeAllRequestInput,
  AdminCredentialsUpdated,
  AdminCredentialsUpdateRequestInput,
  AdminEventPage,
  AdminEventRetention,
  AdminEventType,
  AdminGrantCreateRequestInput,
  AdminGrantDeleteRequestInput,
  AdminGroup,
  AdminGroupCreateRequestInput,
  AdminGroupDeleteRequestInput,
  AdminGroupMemberAddRequestInput,
  AdminGroupMemberPage,
  AdminGroupMemberRemoveRequestInput,
  AdminGroupMemberResult,
  AdminGroupPage,
  AdminGroupPatchInput,
  AdminGroupRoleAssignRequestInput,
  AdminGroupRoleRemoveRequestInput,
  AdminGroupRoleResult,
  AdminIdJagSubjectImportApplyRequestInput,
  AdminIdJagSubjectImportPlan,
  AdminIdJagSubjectImportRequestInput,
  AdminIdJagSubjectImportResult,
  AdminImportApplyResult,
  AdminImportPlan,
  AdminKeyRetirement,
  AdminKeyRetireRequestInput,
  AdminKeyRotateRequestInput,
  AdminKeyRotation,
  AdminOperatorRealmSplit,
  AdminOperatorRealmSplitRequestInput,
  AdminPluginKey,
  AdminPluginKeyActivation,
  AdminPluginKeyActivationRequestInput,
  AdminPluginKeyImportRequestInput,
  AdminRealm,
  AdminRealmCreated,
  AdminRealmCreateRequestInput,
  AdminRealmDeleteRequestInput,
  AdminRealmDisableRequestInput,
  AdminRealmEnableRequestInput,
  AdminRealmEndpointHost,
  AdminRealmFile,
  AdminRealmHostAddRequestInput,
  AdminRealmHostRemoveRequestInput,
  AdminRealmImportApplyRequestInput,
  AdminRealmImportRequestInput,
  AdminRealmKeyDetail,
  AdminRealmKeys,
  AdminRealmPage,
  AdminRealmPolicyPatchInput,
  AdminRealmRole,
  AdminRealmRoleCreateRequestInput,
  AdminRealmRoleDeleteRequestInput,
  AdminRealmRolePage,
  AdminRealmRolePatchInput,
  AdminRealmSandboxPairing,
  AdminRealmSessionList,
  AdminRealmSessionRevocation,
  AdminRealmSessionsRevokeAllRequestInput,
  AdminRegisteredClient,
  AdminRequiredActionJob,
  AdminRequiredActionJobCreateRequestInput,
  AdminRequiredActionNameInput,
  AdminResourceServer,
  AdminResourceServerCreateRequestInput,
  AdminResourceServerDeleteRequestInput,
  AdminResourceServerPage,
  AdminResourceServerPatchInput,
  AdminRole,
  AdminRoleCreateRequestInput,
  AdminRoleDeleteRequestInput,
  AdminRolePage,
  AdminRolePatchInput,
  AdminSandboxRealmCreateRequestInput,
  AdminScope,
  AdminScopeCreateRequestInput,
  AdminScopeDeleteRequestInput,
  AdminScopePage,
  AdminScopePatchInput,
  AdminSearchResult,
  AdminServerInfo,
  AdminServiceAccount,
  AdminServiceAccountCreateRequestInput,
  AdminServiceAccountDeleteRequestInput,
  AdminServiceAccountDisableRequestInput,
  AdminServiceAccountEnableRequestInput,
  AdminServiceAccountPage,
  AdminTokenMapper,
  AdminTokenMapperCreateRequestInput,
  AdminTokenMapperDeleteRequestInput,
  AdminTokenMapperDryRun,
  AdminTokenMapperDryRunRequestInput,
  AdminTokenMapperPage,
  AdminTokenMapperPatchInput,
  AdminUpstreamProviderCreateRequestInput,
  AdminUpstreamProviderDeleteRequestInput,
  AdminUpstreamProviderDetail,
  AdminUpstreamProviderDisableRequestInput,
  AdminUpstreamProviderEnableRequestInput,
  AdminUpstreamProviderMapper,
  AdminUpstreamProviderMapperCreateRequestInput,
  AdminUpstreamProviderMapperDeleteRequestInput,
  AdminUpstreamProviderMapperPage,
  AdminUpstreamProviderMapperPatchInput,
  AdminUpstreamProviderOrderInput,
  AdminUpstreamProviderOrderResult,
  AdminUpstreamProviderPage,
  AdminUpstreamProviderPatchInput,
  AdminUpstreamProviderTest,
  AdminUpstreamProviderTestRequestInput,
  AdminUser,
  AdminUserAgent,
  AdminUserConsent,
  AdminUserConsentDeleteRequestInput,
  AdminUserCreateRequestInput,
  AdminUserDetail,
  AdminUserDisableRequestInput,
  AdminUserEnableRequestInput,
  AdminUserExport,
  AdminUserIdentifierUpdateRequestInput,
  AdminUserIdJagSubjectLinkRequestInput,
  AdminUserIdJagSubjectUnlinkRequestInput,
  AdminUserLinkCopied,
  AdminUserLinkCopyRequestInput,
  AdminUserLinkedAccount,
  AdminUserLinkedAccountDeleteRequestInput,
  AdminUserLinkSendRequestInput,
  AdminUserPage,
  AdminUserPasskeyDeleteRequestInput,
  AdminUserPatchInput,
  AdminUserRecoveryCodesDeleteRequestInput,
  AdminUserRequiredActionAdded,
  AdminUserRequiredActionAddRequestInput,
  AdminUserRequiredActionDeleteRequestInput,
  AdminUserRequiredActionList,
  AdminUserSession,
  AdminUserSessionDeleteRequestInput,
  AdminUserSessionsRevocation,
  AdminUserSessionsRevokeAllRequestInput,
  AdminUserTotpDeleteRequestInput,
  AdminWebhookDeliveryPage,
  AdminWebhookRedeliverRequestInput,
  AdminWebhookRedeliveryQueued,
  AdminWebhookSecretRotationRequestInput,
  AdminWebhookSubscription,
  AdminWebhookSubscriptionCreateRequestInput,
  AdminWebhookSubscriptionDeleteRequestInput,
  AdminWebhookSubscriptionPage,
  AdminWebhookSubscriptionPatchInput,
  AdminWebhookSubscriptionRead,
  AdminWebhookSubscriptionWithSecret,
  AdminWebhookTestQueued,
  AdminWebhookTestRequestInput,
  InspectTokenRequestInput,
  TokenInspection,
  TokenNotIssuedByRealm,
} from './admin-types.js';

/** The version of the admin API this client was generated for: its path is `/admin/v1-rc.0`. */
export const ADMIN_API_VERSION = 'v1-rc.0';

/** Every operation: its request (path, query and header parameters, body), the body of a successful answer, and whether it is a security operation. */
export interface AdminOperations {
  /** File an approval for one request of a security operation */
  'approvals.create': {
    request: {
      path: { realmId: string };
      body: {
        /** The id of the security operation the approval is for. */
        operation: string;
        /** The operation's path parameters but `realmId`, which is the realm of the approval's path. */
        params?: {
          [key: string]: string;
        };
        /** The operation's query, as its URL carries it. */
        query?: {
          [key: string]: string | string[];
        };
        /** The operation's body, as it will be sent. */
        body?: unknown;
        /** Why the requester asks. An approver sees it as quoted text, never as the operation. */
        reason?: string;
      };
    };
    data: {
      id: string;
      realmId: string;
      status:
        | 'pending'
        | 'approved'
        | 'denied'
        | 'cancelled'
        | 'consumed'
        | 'expired';
      operation: string;
      method: string;
      params: {
        [key: string]: unknown;
      };
      query: {
        [key: string]: unknown;
      };
      reason: string | null;
      requester: {
        kind: 'human' | 'service_account';
        realmId: string;
        accountId: string;
      };
      approvalsRequired: number;
      approvals: Array<{
        realmId: string;
        accountId: string;
        credential: string;
        factor: string;
        approvedAt: string;
      }>;
      createdAt: string;
      expiresAt: string;
      usedAt: string | null;
      /** The approval page, on the requester's realm: `/approvals/{realmId}/{approvalId}` under its issuer, `realmId` naming the realm the approval acts on. */
      approvalUrl: string;
      /** The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead. */
      display: {
        operation: string;
        title: string;
        fields: Array<{
          label: string;
          value: string;
          before?: string;
        }>;
        reason: {
          type: 'quote';
          source: 'requester';
          text: string;
        } | null;
      } | null;
      /** Whether a second admin's approval is recommended, as for every security operation, or mandatory, where the realm requires it for this request (`admin.twoAdminMandatoryOperations`). `approvalsRequired` is 2 exactly when it is mandatory. */
      twoAdmin: 'recommended' | 'mandatory';
      /** How many admins other than the requester could give a second approval now: those with a live grant holding approvals.approve on the realm made before the request, none created, granted a role or changed in the last 7 days. It counts the grants the caller’s realm sees: for a caller of another realm than the operator realm, none on every realm. Zero is the admin console’s cue for its single-admin warning. */
      eligibleApprovers: number;
    };
    security: true;
  };
  /** List the approval requests the caller may read */
  'approvals.list': {
    request: {
      path: { realmId: string };
      query?: {
        limit?: number;
        cursor?: string;
        view?: 'mine' | 'waiting';
        status?:
          | 'pending'
          | 'approved'
          | 'denied'
          | 'cancelled'
          | 'consumed'
          | 'expired';
      };
    };
    data: {
      items: Array<{
        id: string;
        realmId: string;
        status:
          | 'pending'
          | 'approved'
          | 'denied'
          | 'cancelled'
          | 'consumed'
          | 'expired';
        operation: string;
        method: string;
        params: {
          [key: string]: unknown;
        };
        query: {
          [key: string]: unknown;
        };
        reason: string | null;
        requester: {
          kind: 'human' | 'service_account';
          realmId: string;
          accountId: string;
        };
        approvalsRequired: number;
        approvals: Array<{
          realmId: string;
          accountId: string;
          credential: string;
          factor: string;
          approvedAt: string;
        }>;
        createdAt: string;
        expiresAt: string;
        usedAt: string | null;
        /** The approval page, on the requester's realm: `/approvals/{realmId}/{approvalId}` under its issuer, `realmId` naming the realm the approval acts on. */
        approvalUrl: string;
        /** The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead. */
        display: {
          operation: string;
          title: string;
          fields: Array<{
            label: string;
            value: string;
            before?: string;
          }>;
          reason: {
            type: 'quote';
            source: 'requester';
            text: string;
          } | null;
        } | null;
        /** Where the caller stands towards the request. */
        caller: {
          /** Whether the caller may give the request an approval now, on its approval page (`approvalUrl`): an approval of an admin other than the requester, as the two-admin rule judges it. A requester's own step-up is not counted here: `approvals` says whether it is in. */
          mayApprove: boolean;
          /** Why the caller may not approve it; `null` when it may. `own_request`: the caller filed it. `already_approved`: the caller gave it an approval. `not_pending`: it waits for no approval any more. `recent_change`: in the 7 days before the request the caller's account was created, was granted a role, or had its credentials, identifier or contact address changed. `requester_passkey`: every passkey the caller could approve with is registered to the requester's account. `shared_passkey`: none of the caller's passkeys may give it an approval, and at least one only because it gave the request an approval already or is registered to an account that did. `no_passkey`: the deployment's approval factor holds no passkey of the caller's. `no_factor`: the deployment has no approval factor, so its approval page takes no approval. */
          refusal:
            | 'own_request'
            | 'already_approved'
            | 'not_pending'
            | 'recent_change'
            | 'requester_passkey'
            | 'shared_passkey'
            | 'no_passkey'
            | 'no_factor'
            | null;
        };
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** List the server's security operations */
  'securityOperations.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: Array<{
        /** The operation's id, its operationId in the admin API's OpenAPI document, as the mandatory two-admin set names it. */
        operation: string;
        /** What the operation does, in one sentence. */
        description: string;
        /** The effects that make it a security operation (ADR-019 Decision 7). */
        effects: Array<
          | 'credential-path'
          | 'token-content'
          | 'issue-for-other'
          | 'administration'
          | 'import'
          | 'federation-operator'
          | 'key-custody'
          | 'realm-lifecycle'
          | 'authority-tree-power'
          | 'posture-loosening'
          | 'bulk-revocation'
        >;
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** Read an approval request */
  'approvals.get': {
    request: { path: { realmId: string; approvalId: string } };
    data: {
      id: string;
      realmId: string;
      status:
        | 'pending'
        | 'approved'
        | 'denied'
        | 'cancelled'
        | 'consumed'
        | 'expired';
      operation: string;
      method: string;
      params: {
        [key: string]: unknown;
      };
      query: {
        [key: string]: unknown;
      };
      reason: string | null;
      requester: {
        kind: 'human' | 'service_account';
        realmId: string;
        accountId: string;
      };
      approvalsRequired: number;
      approvals: Array<{
        realmId: string;
        accountId: string;
        credential: string;
        factor: string;
        approvedAt: string;
      }>;
      createdAt: string;
      expiresAt: string;
      usedAt: string | null;
      /** The approval page, on the requester's realm: `/approvals/{realmId}/{approvalId}` under its issuer, `realmId` naming the realm the approval acts on. */
      approvalUrl: string;
      /** The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead. */
      display: {
        operation: string;
        title: string;
        fields: Array<{
          label: string;
          value: string;
          before?: string;
        }>;
        reason: {
          type: 'quote';
          source: 'requester';
          text: string;
        } | null;
      } | null;
    };
    security: false;
  };
  /** Withdraw an approval request the caller filed */
  'approvals.cancel': {
    request: {
      path: { realmId: string; approvalId: string };
      headers: { 'if-match': string };
    };
    data: {
      id: string;
      realmId: string;
      status:
        | 'pending'
        | 'approved'
        | 'denied'
        | 'cancelled'
        | 'consumed'
        | 'expired';
      operation: string;
      method: string;
      params: {
        [key: string]: unknown;
      };
      query: {
        [key: string]: unknown;
      };
      reason: string | null;
      requester: {
        kind: 'human' | 'service_account';
        realmId: string;
        accountId: string;
      };
      approvalsRequired: number;
      approvals: Array<{
        realmId: string;
        accountId: string;
        credential: string;
        factor: string;
        approvedAt: string;
      }>;
      createdAt: string;
      expiresAt: string;
      usedAt: string | null;
      /** The approval page, on the requester's realm: `/approvals/{realmId}/{approvalId}` under its issuer, `realmId` naming the realm the approval acts on. */
      approvalUrl: string;
      /** The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead. */
      display: {
        operation: string;
        title: string;
        fields: Array<{
          label: string;
          value: string;
          before?: string;
        }>;
        reason: {
          type: 'quote';
          source: 'requester';
          text: string;
        } | null;
      } | null;
    };
    security: true;
  };
  /** Seal a value for a security operation's secret member in the realm */
  'secrets.seal': {
    request: {
      path: { realmId: string };
      body: {
        /** The security operation whose request will carry the value, such as `plugins.update`. */
        operation: string;
        /** The secret member of that operation's body the value is for, as a JSON Pointer (RFC 6901), such as `/secrets/clientSecret`: one the operation declares secret. */
        member: string;
        /** The path parameters of the operation's request the value is for, but realmId, such as `{ "plugin": "corp-sso" }`: the value opens only in a request with the same ones. None when the operation's path names only the realm. */
        params?: {
          [key: string]: string;
        };
        /** The secret. Write-only: no response, row or log holds it. */
        value: string;
      };
    };
    data: {
      operation: string;
      member: string;
      /** The value, encrypted for this member of this operation in this realm: what the operation's request sends at the member, as { "sealed": … }. */
      sealed: string;
    };
    security: false;
  };
  /** Read a realm and its policies */
  'realms.get': {
    request: { path: { realmId: string } };
    data: AdminRealm;
    security: false;
  };
  /** Delete a realm */
  'realms.delete': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body?: AdminRealmDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Change a realm's policies */
  'realms.policies.update': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body: AdminRealmPolicyPatchInput;
    };
    data: AdminRealm;
    security: true;
  };
  /** Preview a change of a realm's policies */
  'realms.policies.preview': {
    request: { path: { realmId: string }; body: AdminRealmPolicyPatchInput };
    data: AdminChangePreview;
    security: false;
  };
  /** List the deployment's realms */
  'realms.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminRealmPage;
    security: false;
  };
  /** Create a realm */
  'realms.create': {
    request: { path: { realmId: string }; body: AdminRealmCreateRequestInput };
    data: AdminRealmCreated;
    security: true;
  };
  /** Disable a realm */
  'realms.disable': {
    request: {
      path: { realmId: string };
      body?: AdminRealmDisableRequestInput;
    };
    data: AdminRealm;
    security: false;
  };
  /** Enable a realm */
  'realms.enable': {
    request: { path: { realmId: string }; body?: AdminRealmEnableRequestInput };
    data: AdminRealm;
    security: false;
  };
  /** Add an endpoint host to a realm */
  'realms.hosts.add': {
    request: { path: { realmId: string }; body: AdminRealmHostAddRequestInput };
    data: AdminRealmEndpointHost;
    security: false;
  };
  /** Remove an endpoint host from a realm */
  'realms.hosts.remove': {
    request: {
      path: { realmId: string; host: string };
      body?: AdminRealmHostRemoveRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** Create a live realm's sandbox realm */
  'realms.sandbox.create': {
    request: {
      path: { realmId: string };
      body: AdminSandboxRealmCreateRequestInput;
    };
    data: AdminRealmCreated;
    security: true;
  };
  /** Read a realm's sandbox pairing */
  'realms.sandbox.get': {
    request: { path: { realmId: string } };
    data: AdminRealmSandboxPairing;
    security: false;
  };
  /** Split the operator realm from the default realm */
  'realms.operator.split': {
    request: {
      path: { realmId: string };
      body: AdminOperatorRealmSplitRequestInput;
    };
    data: AdminOperatorRealmSplit;
    security: true;
  };
  /** List a realm's brand logos */
  'realms.brand.logos.list': {
    request: { path: { realmId: string } };
    data: AdminBrandLogos;
    security: false;
  };
  /** Read a realm's brand logo */
  'realms.brand.logos.get': {
    request: { path: { realmId: string; scheme: 'light' | 'dark' } };
    data: AdminBrandLogoImage;
    security: false;
  };
  /** Upload a realm's brand logo */
  'realms.brand.logos.put': {
    request: {
      path: { realmId: string; scheme: 'light' | 'dark' };
      headers: { 'if-match': string };
      body: AdminBrandLogoUploadInput;
    };
    data: AdminBrandLogo;
    security: false;
  };
  /** Delete a realm's brand logo */
  'realms.brand.logos.delete': {
    request: {
      path: { realmId: string; scheme: 'light' | 'dark' };
      body?: AdminBrandLogoDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** List the installed AuthMethod plugins and the realm's state of each */
  'plugins.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: Array<{
        /** The plugin's AuthMethod id: the name this API and its path give it. */
        name: string;
        /** The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host. */
        type: string;
        /** The npm package the deployment loaded it from. */
        package: string;
        /** One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`). */
        firstParty: boolean;
        /** The AuthMethod contract version it is written against. */
        contract: string;
        /** The plugin's default display name. */
        displayName: string;
        /** The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says. */
        enabled: boolean;
        /** The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them. */
        config: {
          [key: string]: unknown;
        };
        /** Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin. */
        secrets: Array<{
          path: string;
          set: boolean;
        }>;
        /** The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it. */
        configuredBy: {
          /** The npm package of the plugin that wrote it. */
          package: string;
          /** The AuthMethod type it was written under. */
          type: string;
        } | null;
        /** Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved. */
        mismatch:
          | 'package_unrecorded'
          | 'package_changed'
          | 'type_changed'
          | null;
        /** The version of the realm's state of the plugin; `0` before it was first configured. Its ETag. */
        version: number;
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** Read an installed AuthMethod plugin and the realm's state of it */
  'plugins.get': {
    request: { path: { realmId: string; plugin: string } };
    data: {
      /** The plugin's AuthMethod id: the name this API and its path give it. */
      name: string;
      /** The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host. */
      type: string;
      /** The npm package the deployment loaded it from. */
      package: string;
      /** One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`). */
      firstParty: boolean;
      /** The AuthMethod contract version it is written against. */
      contract: string;
      /** The plugin's default display name. */
      displayName: string;
      /** The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says. */
      enabled: boolean;
      /** The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them. */
      config: {
        [key: string]: unknown;
      };
      /** Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin. */
      secrets: Array<{
        path: string;
        set: boolean;
      }>;
      /** The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it. */
      configuredBy: {
        /** The npm package of the plugin that wrote it. */
        package: string;
        /** The AuthMethod type it was written under. */
        type: string;
      } | null;
      /** Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved. */
      mismatch:
        | 'package_unrecorded'
        | 'package_changed'
        | 'type_changed'
        | null;
      /** The version of the realm's state of the plugin; `0` before it was first configured. Its ETag. */
      version: number;
    };
    security: false;
  };
  /** Replace an AuthMethod plugin's configuration in the realm */
  'plugins.update': {
    request: {
      path: { realmId: string; plugin: string };
      headers: { 'if-match': string };
      body: {
        /** The version of the realm's state of the plugin this configure replaces, as its read gave it (`0` before it was first configured). The approval binds it; a state that moved since answers 412. */
        version: number;
        /** The plugin's plain config members: the whole config, replaced. */
        config: {
          [key: string]: unknown;
        };
        /** Secret members to set to a sealed value (`{ sealed }`, from secrets.seal for plugins.update and the member `/secrets/<path>`) or clear (`null`), by path. One not named keeps its value. */
        secrets?: {
          [key: string]: {
            /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
            sealed: string;
          } | null;
        };
      };
    };
    data: {
      /** The plugin's AuthMethod id: the name this API and its path give it. */
      name: string;
      /** The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host. */
      type: string;
      /** The npm package the deployment loaded it from. */
      package: string;
      /** One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`). */
      firstParty: boolean;
      /** The AuthMethod contract version it is written against. */
      contract: string;
      /** The plugin's default display name. */
      displayName: string;
      /** The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says. */
      enabled: boolean;
      /** The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them. */
      config: {
        [key: string]: unknown;
      };
      /** Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin. */
      secrets: Array<{
        path: string;
        set: boolean;
      }>;
      /** The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it. */
      configuredBy: {
        /** The npm package of the plugin that wrote it. */
        package: string;
        /** The AuthMethod type it was written under. */
        type: string;
      } | null;
      /** Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved. */
      mismatch:
        | 'package_unrecorded'
        | 'package_changed'
        | 'type_changed'
        | null;
      /** The version of the realm's state of the plugin; `0` before it was first configured. Its ETag. */
      version: number;
    };
    security: true;
  };
  /** Enable an AuthMethod plugin in the realm */
  'plugins.enable': {
    request: {
      path: { realmId: string; plugin: string };
      headers: { 'if-match': string };
      body: {
        /** The version of the realm's state of the plugin this enable acts on, as its read gave it (`0` before it was first configured). The approval binds it; a state that moved since answers 412. */
        version: number;
      };
    };
    data: {
      /** The plugin's AuthMethod id: the name this API and its path give it. */
      name: string;
      /** The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host. */
      type: string;
      /** The npm package the deployment loaded it from. */
      package: string;
      /** One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`). */
      firstParty: boolean;
      /** The AuthMethod contract version it is written against. */
      contract: string;
      /** The plugin's default display name. */
      displayName: string;
      /** The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says. */
      enabled: boolean;
      /** The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them. */
      config: {
        [key: string]: unknown;
      };
      /** Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin. */
      secrets: Array<{
        path: string;
        set: boolean;
      }>;
      /** The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it. */
      configuredBy: {
        /** The npm package of the plugin that wrote it. */
        package: string;
        /** The AuthMethod type it was written under. */
        type: string;
      } | null;
      /** Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved. */
      mismatch:
        | 'package_unrecorded'
        | 'package_changed'
        | 'type_changed'
        | null;
      /** The version of the realm's state of the plugin; `0` before it was first configured. Its ETag. */
      version: number;
    };
    security: true;
  };
  /** Disable an AuthMethod plugin in the realm */
  'plugins.disable': {
    request: {
      path: { realmId: string; plugin: string };
      body: {
        /** The version of the realm's state of the plugin this disable acts on, as its read gave it (`0` before it was first configured). The approval binds it; a state that moved since answers 412. */
        version: number;
      };
    };
    data: {
      /** The plugin's AuthMethod id: the name this API and its path give it. */
      name: string;
      /** The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host. */
      type: string;
      /** The npm package the deployment loaded it from. */
      package: string;
      /** One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`). */
      firstParty: boolean;
      /** The AuthMethod contract version it is written against. */
      contract: string;
      /** The plugin's default display name. */
      displayName: string;
      /** The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says. */
      enabled: boolean;
      /** The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them. */
      config: {
        [key: string]: unknown;
      };
      /** Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin. */
      secrets: Array<{
        path: string;
        set: boolean;
      }>;
      /** The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it. */
      configuredBy: {
        /** The npm package of the plugin that wrote it. */
        package: string;
        /** The AuthMethod type it was written under. */
        type: string;
      } | null;
      /** Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved. */
      mismatch:
        | 'package_unrecorded'
        | 'package_changed'
        | 'type_changed'
        | null;
      /** The version of the realm's state of the plugin; `0` before it was first configured. Its ETag. */
      version: number;
    };
    security: true;
  };
  /** Import a provider-issued private key as an AuthMethod plugin's client-assertion key */
  'plugins.keys.import': {
    request: {
      path: { realmId: string; plugin: string };
      body: AdminPluginKeyImportRequestInput;
    };
    data: AdminPluginKey;
    security: true;
  };
  /** Switch an AuthMethod plugin's client assertions to its next key */
  'plugins.keys.activate': {
    request: {
      path: { realmId: string; plugin: string };
      body: AdminPluginKeyActivationRequestInput;
    };
    data: AdminPluginKeyActivation;
    security: true;
  };
  /** Verify an account as the operator */
  'users.verify': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body: AdminAccountVerificationRequestInput;
    };
    data: AdminAccountVerification;
    security: true;
  };
  /** Delete an account */
  'users.delete': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminAccountDeletionRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Read an account */
  'users.get': {
    request: { path: { realmId: string; userId: string } };
    data: AdminUserDetail;
    security: false;
  };
  /** Edit an account */
  'users.update': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body: AdminUserPatchInput;
    };
    data: AdminUser;
    security: false;
  };
  /** List the accounts of a realm */
  'users.list': {
    request: {
      path: { realmId: string };
      query?: {
        limit?: number;
        cursor?: string;
        q?: string;
        enabled?: 'true' | 'false';
        attribute?: string;
        attributeValue?: string;
        role?: string;
        credentialType?: string;
        createdAfter?: string;
        createdBefore?: string;
        lastSignInAfter?: string;
        lastSignInBefore?: string;
      };
    };
    data: AdminUserPage;
    security: false;
  };
  /** Create an account by invitation */
  'users.create': {
    request: { path: { realmId: string }; body: AdminUserCreateRequestInput };
    data: AdminUser;
    security: false;
  };
  /** Disable an account */
  'users.disable': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserDisableRequestInput;
    };
    data: AdminUser;
    security: false;
  };
  /** Enable an account */
  'users.enable': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserEnableRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Mail a set-up or reset link to an account's contact address */
  'users.links.send': {
    request: {
      path: { realmId: string; userId: string };
      body?: AdminUserLinkSendRequestInput;
    };
    data: AdminUser;
    security: false;
  };
  /** Copy a one-time set-up or reset link */
  'users.links.copy': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserLinkCopyRequestInput;
    };
    data: AdminUserLinkCopied;
    security: true;
  };
  /** Change an account's email address */
  'users.identifiers.update': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body: AdminUserIdentifierUpdateRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Remove a passkey from an account */
  'users.passkeys.delete': {
    request: {
      path: { realmId: string; userId: string; credentialId: string };
      headers: { 'if-match': string };
      body?: AdminUserPasskeyDeleteRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Remove an account's authenticator app */
  'users.totp.delete': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserTotpDeleteRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Unlink an upstream or wallet account from an account */
  'users.linkedAccounts.delete': {
    request: {
      path: { realmId: string; userId: string; credentialId: string };
      headers: { 'if-match': string };
      body?: AdminUserLinkedAccountDeleteRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Remove an account's recovery codes */
  'users.recoveryCodes.delete': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserRecoveryCodesDeleteRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Link an enterprise subject to an account */
  'users.idJagSubjects.create': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body: AdminUserIdJagSubjectLinkRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Unlink an enterprise subject from an account */
  'users.idJagSubjects.delete': {
    request: {
      path: { realmId: string; userId: string; credentialId: string };
      headers: { 'if-match': string };
      body?: AdminUserIdJagSubjectUnlinkRequestInput;
    };
    data: AdminUser;
    security: true;
  };
  /** Plan an import of enterprise subject links */
  'idJagSubjects.imports.plan': {
    request: {
      path: { realmId: string };
      body: AdminIdJagSubjectImportRequestInput;
    };
    data: AdminIdJagSubjectImportPlan;
    security: false;
  };
  /** Apply an import of enterprise subject links */
  'idJagSubjects.imports.apply': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body: AdminIdJagSubjectImportApplyRequestInput;
    };
    data: AdminIdJagSubjectImportResult;
    security: true;
  };
  /** List an account's sessions */
  'users.sessions.list': {
    request: {
      path: { realmId: string; userId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: AdminUserSession[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** End one session of an account */
  'users.sessions.delete': {
    request: {
      path: { realmId: string; userId: string; sessionId: string };
      body?: AdminUserSessionDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** Sign an account out everywhere */
  'users.sessions.revokeAll': {
    request: {
      path: { realmId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminUserSessionsRevokeAllRequestInput;
    };
    data: AdminUserSessionsRevocation;
    security: true;
  };
  /** List an account's consents */
  'users.consents.list': {
    request: {
      path: { realmId: string; userId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: AdminUserConsent[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** Revoke one consent of an account */
  'users.consents.delete': {
    request: {
      path: { realmId: string; userId: string; consentId: string };
      body?: AdminUserConsentDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** List an account's linked accounts */
  'users.linkedAccounts.list': {
    request: {
      path: { realmId: string; userId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: AdminUserLinkedAccount[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** Export an account's data */
  'users.export': {
    request: { path: { realmId: string; userId: string } };
    data: AdminUserExport;
    security: false;
  };
  /** List an account's required actions */
  'users.requiredActions.list': {
    request: {
      path: { realmId: string; userId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminUserRequiredActionList;
    security: false;
  };
  /** Require an action of an account */
  'users.requiredActions.add': {
    request: {
      path: { realmId: string; userId: string };
      body: AdminUserRequiredActionAddRequestInput;
    };
    data: AdminUserRequiredActionAdded;
    security: false;
  };
  /** Clear an account's required action */
  'users.requiredActions.delete': {
    request: {
      path: {
        realmId: string;
        userId: string;
        action: AdminRequiredActionNameInput;
      };
      body?: AdminUserRequiredActionDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** Require an action of every member of a group */
  'groups.requiredActionJobs.create': {
    request: {
      path: { realmId: string; groupId: string };
      body: AdminRequiredActionJobCreateRequestInput;
    };
    data: AdminRequiredActionJob;
    security: false;
  };
  /** Read a group's required-action job */
  'groups.requiredActionJobs.get': {
    request: { path: { realmId: string; groupId: string; jobId: string } };
    data: AdminRequiredActionJob;
    security: false;
  };
  /** List the clients of a realm */
  'clients.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string; q?: string };
    };
    data: AdminClientPage;
    security: false;
  };
  /** Register a client */
  'clients.create': {
    request: { path: { realmId: string }; body: AdminClientCreateRequestInput };
    data: AdminRegisteredClient;
    security: true;
  };
  /** Read a client */
  'clients.get': {
    request: { path: { realmId: string; clientId: string } };
    data: AdminClient;
    security: false;
  };
  /** Change a client */
  'clients.update': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body: AdminClientPatchInput;
    };
    data: AdminClient;
    security: true;
  };
  /** Delete a client */
  'clients.delete': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body?: AdminClientDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Preview a change of a client */
  'clients.preview': {
    request: {
      path: { realmId: string; clientId: string };
      body: AdminClientPatchInput;
    };
    data: AdminChangePreview;
    security: false;
  };
  /** Enable a client */
  'clients.enable': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body?: AdminClientEnableRequestInput;
    };
    data: AdminClient;
    security: true;
  };
  /** Suspend a client */
  'clients.disable': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body?: AdminClientDisableRequestInput;
    };
    data: AdminClient;
    security: true;
  };
  /** List a client's secrets */
  'clients.secrets.list': {
    request: {
      path: { realmId: string; clientId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: Array<{
        /** The secret's id, as its events name it. */
        id: string;
        label: string;
        createdAt: string;
        /** When the secret last authenticated its client, to the minute; `null` when it never has. Tells which secret a deployment still uses before one is retired. */
        lastUsedAt: string | null;
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** Add a secret to a client */
  'clients.secrets.create': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body?: AdminClientSecretCreateRequestInput;
    };
    data: AdminAddedClientSecret;
    security: true;
  };
  /** Retire a client's secret */
  'clients.secrets.delete': {
    request: {
      path: { realmId: string; clientId: string; secretId: string };
      headers: { 'if-match': string };
      body?: AdminClientSecretDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** List a client's refresh families */
  'clients.refreshFamilies.list': {
    request: {
      path: { realmId: string; clientId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: Array<{
        /** The refresh family: every refresh token one grant issued and its rotations. */
        familyId: string;
        user: {
          /** The user's id: the `sub` of the tokens the client was issued. */
          id: string;
          /** The first and last name an admin or an import gave the user, never the display name the user gave themselves; `null` when the account has neither, and, on the developer API, when the user has not shared their profile with the client: their consent to it does not hold the `profile` scope. */
          displayName: string | null;
        };
        /** The scopes its live refresh token carries. */
        scopes: string[];
        /** When the grant that started the family was made. */
        createdAt: string;
        /** When the client last used the family, to the second: when its live refresh token was issued by a refresh. `null` when the client has not refreshed it yet. */
        lastUsedAt: string | null;
        /** When its live refresh token expires. */
        expiresAt: string;
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** Revoke one of a client's refresh families */
  'clients.refreshFamilies.delete': {
    request: {
      path: { realmId: string; clientId: string; familyId: string };
      body?: AdminClientRefreshFamilyDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** List a client's sessions */
  'clients.sessions.list': {
    request: {
      path: { realmId: string; clientId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: Array<{
        /** The session: the `sid` the ID tokens it issued to the client carry. */
        sessionId: string;
        user: {
          /** The user's id: the `sub` of the tokens the client was issued. */
          id: string;
          /** The first and last name an admin or an import gave the user, never the display name the user gave themselves; `null` when the account has neither, and, on the developer API, when the user has not shared their profile with the client: their consent to it does not hold the `profile` scope. */
          displayName: string | null;
        };
        /** When the user signed in to QAuth with this session. */
        signedInAt: string;
        /** When the session first signed the user in to this client. */
        firstSeenAt: string;
        /** When the session ends at the latest. */
        expiresAt: string;
      }>;
      nextCursor: string | null;
    };
    security: false;
  };
  /** End a client's part of a session */
  'clients.sessions.delete': {
    request: {
      path: { realmId: string; clientId: string; sessionId: string };
      body?: AdminClientSessionDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** Revoke every session and refresh family of a client */
  'clients.sessions.revokeAll': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body?: AdminClientSessionsRevokeAllRequestInput;
    };
    data: {
      /** How many refresh tokens it revoked, of every family of the client. */
      revokedRefreshTokens: number;
      /** How many sessions' parts for the client it ended; each user stays signed in to QAuth and to other clients. */
      endedSessions: number;
    };
    security: true;
  };
  /** Read a client's logo */
  'clients.logo.get': {
    request: { path: { realmId: string; clientId: string } };
    data: AdminClientLogoImage;
    security: false;
  };
  /** Upload a client's logo */
  'clients.logo.put': {
    request: {
      path: { realmId: string; clientId: string };
      headers: { 'if-match': string };
      body: AdminClientLogoUploadInput;
    };
    data: AdminClientLogo;
    security: false;
  };
  /** Delete a client's logo */
  'clients.logo.delete': {
    request: {
      path: { realmId: string; clientId: string };
      body?: AdminClientLogoDeleteRequestInput;
    };
    data: undefined;
    security: false;
  };
  /** Validate a client metadata document */
  'cimd.validate': {
    request: {
      path: { realmId: string };
      body: {
        /** The URL of the Client ID Metadata Document, as a client would send it as `client_id`. */
        url: string;
      };
    };
    data: {
      /** What authorization would make of the document at the URL now, under the realm’s CIMD policy: `accepted`, the client resolves from it (a suspension an operator set still stands); `refused`, it answers `invalid_client`; `unavailable`, it cannot read the document now, and answers `503` unless it still holds a valid copy it fetched earlier. */
      verdict: 'accepted' | 'refused' | 'unavailable';
      /** Every finding, in the order authorization checks them. */
      findings: Array<{
        /** What was found, as a stable name. */
        code:
          | 'url_too_long'
          | 'url_characters'
          | 'url_unparseable'
          | 'url_not_https'
          | 'url_not_normal_form'
          | 'url_userinfo'
          | 'url_no_path'
          | 'url_fragment'
          | 'cimd_disabled'
          | 'client_id_reserved'
          | 'host_denied'
          | 'host_not_trusted'
          | 'fetch_address_not_public'
          | 'fetch_redirect'
          | 'fetch_refused'
          | 'fetch_timeout'
          | 'fetch_network'
          | 'fetch_busy'
          | 'document_too_large'
          | 'http_status'
          | 'http_unavailable'
          | 'document_not_json'
          | 'document_not_object'
          | 'required_field_missing'
          | 'field_invalid'
          | 'field_ignored'
          | 'jwks_key_refused'
          | 'client_id_mismatch'
          | 'redirect_uri_line_break'
          | 'redirect_uri_characters'
          | 'redirect_uri_unparseable'
          | 'redirect_uri_fragment'
          | 'redirect_uri_target'
          | 'redirect_uri_http_not_loopback'
          | 'redirect_uri_scheme'
          | 'redirect_uri_response_parameter'
          | 'post_logout_redirect_uris_ignored'
          | 'backchannel_logout_uri_ignored'
          | 'grant_types_unsupported'
          | 'grant_type_ignored'
          | 'response_types_unsupported'
          | 'response_type_ignored'
          | 'jwks_and_jwks_uri'
          | 'auth_method_not_listed'
          | 'private_key_jwt_without_keys'
          | 'auth_method_unsupported'
          | 'auth_method_ignored'
          | 'jwks_ignored'
          | 'token_exchange_ignored'
          | 'token_exchange_only'
          | 'scope_ignored';
        /** `error`: authorization refuses the client, or cannot read its document now. `warning`: the client resolves, but QAuth ignores something the document asks for. `info`: QAuth ignores something by design. */
        severity: 'error' | 'warning' | 'info';
        /** The member the finding is about, such as `redirect_uris[1]`; `url` for the URL; `null` for the document or the fetch as a whole. */
        field: string | null;
        /** What QAuth found. It quotes nothing of the document. */
        message: string;
        /** How to fix it. */
        hint: string;
      }>;
    };
    security: false;
  };
  /** Search the realm */
  'search.run': {
    request: {
      path: { realmId: string };
      query: { q: string; limit?: number };
    };
    data: AdminSearchResult;
    security: false;
  };
  /** Inspect a token */
  'tokens.inspect': {
    request: { path: { realmId: string }; body: InspectTokenRequestInput };
    data: TokenInspection | TokenNotIssuedByRealm;
    security: false;
  };
  /** List the resource servers of a realm */
  'resourceServers.list': {
    request: {
      path: { realmId: string };
      query?: {
        limit?: number;
        cursor?: string;
        status?: 'pending' | 'approved' | 'rejected' | 'disabled';
      };
    };
    data: AdminResourceServerPage;
    security: false;
  };
  /** Register a resource server */
  'resourceServers.create': {
    request: {
      path: { realmId: string };
      body: AdminResourceServerCreateRequestInput;
    };
    data: AdminResourceServer;
    security: true;
  };
  /** Read a resource server */
  'resourceServers.get': {
    request: { path: { realmId: string; resourceServerId: string } };
    data: AdminResourceServer;
    security: false;
  };
  /** Change a resource server */
  'resourceServers.update': {
    request: {
      path: { realmId: string; resourceServerId: string };
      headers: { 'if-match': string };
      body: AdminResourceServerPatchInput;
    };
    data: AdminResourceServer;
    security: true;
  };
  /** Delete a resource server */
  'resourceServers.delete': {
    request: {
      path: { realmId: string; resourceServerId: string };
      headers: { 'if-match': string };
      body?: AdminResourceServerDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Preview a change of a resource server */
  'resourceServers.preview': {
    request: {
      path: { realmId: string; resourceServerId: string };
      body: AdminResourceServerPatchInput;
    };
    data: AdminChangePreview;
    security: false;
  };
  /** List the scopes of a realm’s catalog */
  'scopes.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminScopePage;
    security: false;
  };
  /** Add a scope to the catalog */
  'scopes.create': {
    request: { path: { realmId: string }; body: AdminScopeCreateRequestInput };
    data: AdminScope;
    security: true;
  };
  /** Read a scope of the catalog */
  'scopes.get': {
    request: { path: { realmId: string; scopeId: string } };
    data: AdminScope;
    security: false;
  };
  /** Change a scope of the catalog */
  'scopes.update': {
    request: {
      path: { realmId: string; scopeId: string };
      headers: { 'if-match': string };
      body: AdminScopePatchInput;
    };
    data: AdminScope;
    security: true;
  };
  /** Remove a scope from the catalog */
  'scopes.delete': {
    request: {
      path: { realmId: string; scopeId: string };
      headers: { 'if-match': string };
      body?: AdminScopeDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Preview a change of a scope of the catalog */
  'scopes.preview': {
    request: {
      path: { realmId: string; scopeId: string };
      body: AdminScopePatchInput;
    };
    data: AdminChangePreview;
    security: false;
  };
  /** List the token mappers of a client or a scope */
  'mappers.list': {
    request: {
      path: { realmId: string };
      query?: {
        limit?: number;
        cursor?: string;
        client_id?: string;
        scope?: string;
      };
    };
    data: AdminTokenMapperPage;
    security: false;
  };
  /** Add a token mapper */
  'mappers.create': {
    request: {
      path: { realmId: string };
      body: AdminTokenMapperCreateRequestInput;
    };
    data: AdminTokenMapper;
    security: true;
  };
  /** Read a token mapper */
  'mappers.get': {
    request: { path: { realmId: string; mapperId: string } };
    data: AdminTokenMapper;
    security: false;
  };
  /** Change a token mapper */
  'mappers.update': {
    request: {
      path: { realmId: string; mapperId: string };
      headers: { 'if-match': string };
      body: AdminTokenMapperPatchInput;
    };
    data: AdminTokenMapper;
    security: true;
  };
  /** Remove a token mapper */
  'mappers.delete': {
    request: {
      path: { realmId: string; mapperId: string };
      headers: { 'if-match': string };
      body?: AdminTokenMapperDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Dry-run a token mapper for an account */
  'mappers.dryRun': {
    request: {
      path: { realmId: string };
      body: AdminTokenMapperDryRunRequestInput;
    };
    data: AdminTokenMapperDryRun;
    security: false;
  };
  /** List the upstream identity providers of a realm */
  'upstreamProviders.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminUpstreamProviderPage;
    security: false;
  };
  /** Add an upstream OpenID Connect provider */
  'upstreamProviders.create': {
    request: {
      path: { realmId: string };
      body: AdminUpstreamProviderCreateRequestInput;
    };
    data: AdminUpstreamProviderDetail;
    security: true;
  };
  /** Read an upstream identity provider */
  'upstreamProviders.get': {
    request: { path: { realmId: string; provider: string } };
    data: AdminUpstreamProviderDetail;
    security: false;
  };
  /** Change an upstream identity provider */
  'upstreamProviders.update': {
    request: {
      path: { realmId: string; provider: string };
      headers: { 'if-match': string };
      body: AdminUpstreamProviderPatchInput;
    };
    data: AdminUpstreamProviderDetail;
    security: true;
  };
  /** Remove an upstream identity provider */
  'upstreamProviders.delete': {
    request: {
      path: { realmId: string; provider: string };
      headers: { 'if-match': string };
      body?: AdminUpstreamProviderDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Set the order of the upstream identity providers */
  'upstreamProviders.reorder': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body: AdminUpstreamProviderOrderInput;
    };
    data: AdminUpstreamProviderOrderResult;
    security: true;
  };
  /** Turn on an upstream identity provider */
  'upstreamProviders.enable': {
    request: {
      path: { realmId: string; provider: string };
      headers: { 'if-match': string };
      body?: AdminUpstreamProviderEnableRequestInput;
    };
    data: AdminUpstreamProviderDetail;
    security: true;
  };
  /** Turn off an upstream identity provider */
  'upstreamProviders.disable': {
    request: {
      path: { realmId: string; provider: string };
      headers: { 'if-match': string };
      body?: AdminUpstreamProviderDisableRequestInput;
    };
    data: AdminUpstreamProviderDetail;
    security: true;
  };
  /** Test an upstream OpenID Connect provider */
  'upstreamProviders.test': {
    request: {
      path: { realmId: string; provider: string };
      body?: AdminUpstreamProviderTestRequestInput;
    };
    data: AdminUpstreamProviderTest;
    security: false;
  };
  /** List the mappers of an upstream provider */
  'upstreamProviders.mappers.list': {
    request: {
      path: { realmId: string; provider: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminUpstreamProviderMapperPage;
    security: false;
  };
  /** Add a mapper to an upstream provider */
  'upstreamProviders.mappers.create': {
    request: {
      path: { realmId: string; provider: string };
      body: AdminUpstreamProviderMapperCreateRequestInput;
    };
    data: AdminUpstreamProviderMapper;
    security: true;
  };
  /** Read a mapper of an upstream provider */
  'upstreamProviders.mappers.get': {
    request: { path: { realmId: string; provider: string; mapperId: string } };
    data: AdminUpstreamProviderMapper;
    security: false;
  };
  /** Change a mapper of an upstream provider */
  'upstreamProviders.mappers.update': {
    request: {
      path: { realmId: string; provider: string; mapperId: string };
      headers: { 'if-match': string };
      body: AdminUpstreamProviderMapperPatchInput;
    };
    data: AdminUpstreamProviderMapper;
    security: true;
  };
  /** Remove a mapper of an upstream provider */
  'upstreamProviders.mappers.delete': {
    request: {
      path: { realmId: string; provider: string; mapperId: string };
      headers: { 'if-match': string };
      body?: AdminUpstreamProviderMapperDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** List the roles of a realm */
  'roles.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string; client_id?: string };
    };
    data: AdminRealmRolePage;
    security: false;
  };
  /** Create a role */
  'roles.create': {
    request: {
      path: { realmId: string };
      body: AdminRealmRoleCreateRequestInput;
    };
    data: AdminRealmRole;
    security: false;
  };
  /** Read a role */
  'roles.get': {
    request: { path: { realmId: string; roleId: string } };
    data: AdminRealmRole;
    security: false;
  };
  /** Change a role */
  'roles.update': {
    request: {
      path: { realmId: string; roleId: string };
      headers: { 'if-match': string };
      body: AdminRealmRolePatchInput;
    };
    data: AdminRealmRole;
    security: true;
  };
  /** Delete a role */
  'roles.delete': {
    request: {
      path: { realmId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminRealmRoleDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Read what an account holds */
  'users.roles.list': {
    request: { path: { realmId: string; userId: string } };
    data: AdminAccountAccess;
    security: false;
  };
  /** Assign a role to an account */
  'users.roles.assign': {
    request: {
      path: { realmId: string; userId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminAccountRoleAssignRequestInput;
    };
    data: AdminAccountRoleResult;
    security: true;
  };
  /** Remove a role from an account */
  'users.roles.remove': {
    request: {
      path: { realmId: string; userId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminAccountRoleRemoveRequestInput;
    };
    data: AdminAccountRoleResult;
    security: true;
  };
  /** List the groups of a realm */
  'groups.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminGroupPage;
    security: false;
  };
  /** Create a group */
  'groups.create': {
    request: { path: { realmId: string }; body: AdminGroupCreateRequestInput };
    data: AdminGroup;
    security: true;
  };
  /** Read a group */
  'groups.get': {
    request: { path: { realmId: string; groupId: string } };
    data: AdminGroup;
    security: false;
  };
  /** Change a group */
  'groups.update': {
    request: {
      path: { realmId: string; groupId: string };
      headers: { 'if-match': string };
      body: AdminGroupPatchInput;
    };
    data: AdminGroup;
    security: true;
  };
  /** Delete a group */
  'groups.delete': {
    request: {
      path: { realmId: string; groupId: string };
      headers: { 'if-match': string };
      body?: AdminGroupDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Make a group carry a role */
  'groups.roles.assign': {
    request: {
      path: { realmId: string; groupId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminGroupRoleAssignRequestInput;
    };
    data: AdminGroupRoleResult;
    security: true;
  };
  /** Make a group stop carrying a role */
  'groups.roles.remove': {
    request: {
      path: { realmId: string; groupId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminGroupRoleRemoveRequestInput;
    };
    data: AdminGroupRoleResult;
    security: true;
  };
  /** List the members of a group */
  'groups.members.list': {
    request: {
      path: { realmId: string; groupId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminGroupMemberPage;
    security: false;
  };
  /** Add an account to a group */
  'groups.members.add': {
    request: {
      path: { realmId: string; groupId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminGroupMemberAddRequestInput;
    };
    data: AdminGroupMemberResult;
    security: true;
  };
  /** Take an account out of a group */
  'groups.members.remove': {
    request: {
      path: { realmId: string; groupId: string; userId: string };
      headers: { 'if-match': string };
      body?: AdminGroupMemberRemoveRequestInput;
    };
    data: AdminGroupMemberResult;
    security: true;
  };
  /** Read the roles of a client’s service account */
  'clients.serviceAccountRoles.list': {
    request: { path: { realmId: string; clientId: string } };
    data: AdminClientServiceAccountRoles;
    security: false;
  };
  /** Assign a role to a client’s service account */
  'clients.serviceAccountRoles.assign': {
    request: {
      path: { realmId: string; clientId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminClientServiceAccountRoleAssignRequestInput;
    };
    data: AdminClientServiceAccountRoleResult;
    security: true;
  };
  /** Remove a role from a client’s service account */
  'clients.serviceAccountRoles.remove': {
    request: {
      path: { realmId: string; clientId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminClientServiceAccountRoleRemoveRequestInput;
    };
    data: AdminClientServiceAccountRoleResult;
    security: true;
  };
  /** Plan the import of a realm file */
  'realms.imports.plan': {
    request: { path: { realmId: string }; body: AdminRealmImportRequestInput };
    data: AdminImportPlan;
    security: false;
  };
  /** Apply the import of a realm file */
  'realms.imports.apply': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body: AdminRealmImportApplyRequestInput;
    };
    data: AdminImportApplyResult;
    security: true;
  };
  /** Export a realm as a realm file */
  'realms.export': {
    request: { path: { realmId: string } };
    data: AdminRealmFile;
    security: false;
  };
  /** List the webhook subscriptions of a realm */
  'webhooks.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminWebhookSubscriptionPage;
    security: false;
  };
  /** Add a webhook subscription */
  'webhooks.create': {
    request: {
      path: { realmId: string };
      body: AdminWebhookSubscriptionCreateRequestInput;
    };
    data: AdminWebhookSubscriptionWithSecret;
    security: true;
  };
  /** Read a webhook subscription */
  'webhooks.get': {
    request: { path: { realmId: string; subscriptionId: string } };
    data: AdminWebhookSubscriptionRead;
    security: false;
  };
  /** Change a webhook subscription */
  'webhooks.update': {
    request: {
      path: { realmId: string; subscriptionId: string };
      headers: { 'if-match': string };
      body: AdminWebhookSubscriptionPatchInput;
    };
    data: AdminWebhookSubscription;
    security: true;
  };
  /** Delete a webhook subscription */
  'webhooks.delete': {
    request: {
      path: { realmId: string; subscriptionId: string };
      headers: { 'if-match': string };
      body?: AdminWebhookSubscriptionDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Rotate a webhook subscription's signing secret */
  'webhooks.rotateSecret': {
    request: {
      path: { realmId: string; subscriptionId: string };
      body?: AdminWebhookSecretRotationRequestInput;
    };
    data: AdminWebhookSubscriptionWithSecret;
    security: true;
  };
  /** Send a test event to a webhook subscription */
  'webhooks.test': {
    request: {
      path: { realmId: string; subscriptionId: string };
      body?: AdminWebhookTestRequestInput;
    };
    data: AdminWebhookTestQueued;
    security: true;
  };
  /** List a webhook subscription's deliveries */
  'webhooks.deliveries.list': {
    request: {
      path: { realmId: string; subscriptionId: string };
      query?: {
        limit?: number;
        cursor?: string;
        status?: 'pending' | 'delivered' | 'failed';
        eventType?: string[];
      };
    };
    data: AdminWebhookDeliveryPage;
    security: false;
  };
  /** Send a webhook delivery again */
  'webhooks.deliveries.redeliver': {
    request: {
      path: { realmId: string; subscriptionId: string; deliveryId: string };
      body?: AdminWebhookRedeliverRequestInput;
    };
    data: AdminWebhookRedeliveryQueued;
    security: true;
  };
  /** List the event types */
  'eventTypes.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string; category?: 'user' | 'admin' };
    };
    data: {
      items: AdminEventType[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** Read how long the realm keeps its events */
  'eventRetention.get': {
    request: { path: { realmId: string } };
    data: AdminEventRetention;
    security: false;
  };
  /** Read the events of a realm */
  'events.list': {
    request: {
      path: { realmId: string };
      query?: {
        limit?: number;
        cursor?: string;
        type?: string[];
        category?: 'user' | 'admin';
        subject?: string;
        client?: string;
        from?: string;
        to?: string;
        actor?: string;
        ip?: string;
        target?: string;
      };
    };
    data: AdminEventPage;
    security: false;
  };
  /** List the realm's admins */
  'admins.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminAccountPage;
    security: false;
  };
  /** Create an admin account */
  'admins.create': {
    request: {
      path: { realmId: string };
      headers: { 'if-match': string };
      body: AdminAccountCreateRequestInput;
    };
    data: AdminAccountCreated;
    security: true;
  };
  /** Delete an admin account */
  'admins.delete': {
    request: {
      path: { realmId: string; accountId: string };
      headers: { 'if-match': string };
      body?: AdminAccountDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Change an admin account's credentials */
  'admins.credentials.update': {
    request: {
      path: { realmId: string; accountId: string };
      headers: { 'if-match': string };
      body: AdminCredentialsUpdateRequestInput;
    };
    data: AdminCredentialsUpdated;
    security: true;
  };
  /** Grant an admin role */
  'adminGrants.create': {
    request: {
      path: { realmId: string; accountId: string };
      headers: { 'if-match': string };
      body: AdminGrantCreateRequestInput;
    };
    data: AdminAccount;
    security: true;
  };
  /** Remove an admin role */
  'adminGrants.delete': {
    request: {
      path: { realmId: string; accountId: string; grantId: string };
      headers: { 'if-match': string };
      body?: AdminGrantDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** List the realm's custom admin roles */
  'adminRoles.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminRolePage;
    security: false;
  };
  /** Create a custom admin role */
  'adminRoles.create': {
    request: { path: { realmId: string }; body: AdminRoleCreateRequestInput };
    data: AdminRole;
    security: true;
  };
  /** Change a custom admin role */
  'adminRoles.update': {
    request: {
      path: { realmId: string; roleId: string };
      headers: { 'if-match': string };
      body: AdminRolePatchInput;
    };
    data: AdminRole;
    security: true;
  };
  /** Delete a custom admin role */
  'adminRoles.delete': {
    request: {
      path: { realmId: string; roleId: string };
      headers: { 'if-match': string };
      body?: AdminRoleDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** List the operator realm's service accounts */
  'serviceAccounts.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: AdminServiceAccountPage;
    security: false;
  };
  /** Create a service account */
  'serviceAccounts.create': {
    request: {
      path: { realmId: string };
      body: AdminServiceAccountCreateRequestInput;
    };
    data: AdminServiceAccount;
    security: true;
  };
  /** Delete a service account */
  'serviceAccounts.delete': {
    request: {
      path: { realmId: string; serviceAccountId: string };
      headers: { 'if-match': string };
      body?: AdminServiceAccountDeleteRequestInput;
    };
    data: undefined;
    security: true;
  };
  /** Disable a service account */
  'serviceAccounts.disable': {
    request: {
      path: { realmId: string; serviceAccountId: string };
      headers: { 'if-match': string };
      body?: AdminServiceAccountDisableRequestInput;
    };
    data: AdminServiceAccount;
    security: true;
  };
  /** Enable a service account */
  'serviceAccounts.enable': {
    request: {
      path: { realmId: string; serviceAccountId: string };
      headers: { 'if-match': string };
      body?: AdminServiceAccountEnableRequestInput;
    };
    data: AdminServiceAccount;
    security: true;
  };
  /** Read what describes the deployment */
  'serverInfo.get': {
    request: { path: { realmId: string } };
    data: AdminServerInfo;
    security: false;
  };
  /** List a realm's keys */
  'keys.list': {
    request: { path: { realmId: string } };
    data: AdminRealmKeys;
    security: false;
  };
  /** Read one key of a realm */
  'keys.get': {
    request: { path: { realmId: string; kid: string } };
    data: AdminRealmKeyDetail;
    security: false;
  };
  /** Rotate a key before it is due */
  'keys.rotate': {
    request: {
      path: { realmId: string; kid: string };
      headers: { 'if-match': string };
      body?: AdminKeyRotateRequestInput;
    };
    data: AdminKeyRotation;
    security: true;
  };
  /** Retire a key in an emergency */
  'keys.retire': {
    request: {
      path: { realmId: string; kid: string };
      headers: { 'if-match': string };
      body?: AdminKeyRetireRequestInput;
    };
    data: AdminKeyRetirement;
    security: true;
  };
  /** List a realm's sessions */
  'realms.sessions.list': {
    request: {
      path: { realmId: string };
      query?: { limit?: number; cursor?: string; state?: 'live' | 'ended' };
    };
    data: AdminRealmSessionList;
    security: false;
  };
  /** Sign a whole realm out */
  'realms.sessions.revokeAll': {
    request: {
      path: { realmId: string };
      body?: AdminRealmSessionsRevokeAllRequestInput;
    };
    data: AdminRealmSessionRevocation;
    security: true;
  };
  /** Read a realm-wide sign-out */
  'realms.sessionRevocations.get': {
    request: { path: { realmId: string; revocationId: string } };
    data: AdminRealmSessionRevocation;
    security: false;
  };
  /** List a user's agents */
  'users.agents.list': {
    request: {
      path: { realmId: string; userId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: AdminUserAgent[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** Read an agent */
  'agents.get': {
    request: { path: { realmId: string; agentId: string } };
    data: AdminAgent;
    security: false;
  };
  /** List the live sessions of an agent */
  'agents.sessions.list': {
    request: {
      path: { realmId: string; agentId: string };
      query?: { limit?: number; cursor?: string };
    };
    data: {
      items: AdminAgentSession[];
      nextCursor: string | null;
    };
    security: false;
  };
  /** Read an agent's picture */
  'agents.avatar.get': {
    request: { path: { realmId: string; agentId: string } };
    data: AdminAgentAvatarImage;
    security: false;
  };
  /** End every session of an agent */
  'agents.revoke': {
    request: {
      path: { realmId: string; agentId: string };
      headers: { 'if-match': string };
      body?: AdminAgentRevocationRequestInput;
    };
    data: AdminAgentRevocation;
    security: true;
  };
}

/** What each operation needs, from the document: its method and path, its parameters, the body's media type, and its successful statuses. */
export const OPERATIONS = {
  'approvals.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/approvals',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'approvals.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/approvals',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'view', 'status'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'securityOperations.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/security-operations',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'approvals.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}',
    pathParameters: ['realmId', 'approvalId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      approvalId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'approvals.cancel': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}/cancel',
    pathParameters: ['realmId', 'approvalId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      approvalId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: undefined,
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'secrets.seal': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/secrets/seal',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'realms.policies.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/policies',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.policies.preview': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/policies/preview',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/merge-patch+json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/realms',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/realms',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'realms.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/disable',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/enable',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.hosts.add': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/hosts',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'realms.hosts.remove': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/hosts/{host}',
    pathParameters: ['realmId', 'host'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'realms.sandbox.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/sandbox',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'realms.sandbox.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/sandbox',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.operator.split': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/split',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'realms.brand.logos.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/brand/logos',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.brand.logos.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}',
    pathParameters: ['realmId', 'scheme'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.brand.logos.put': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}',
    pathParameters: ['realmId', 'scheme'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.brand.logos.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}',
    pathParameters: ['realmId', 'scheme'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'plugins.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.update': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/config',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/enable',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/disable',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.keys.import': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'plugins.keys.activate': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys/activate',
    pathParameters: ['realmId', 'plugin'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      plugin: '^[a-z][a-z0-9_-]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.verify': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/verification',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'users.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [
      'limit',
      'cursor',
      'q',
      'enabled',
      'attribute',
      'attributeValue',
      'role',
      'credentialType',
      'createdAfter',
      'createdBefore',
      'lastSignInAfter',
      'lastSignInBefore',
    ],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'users.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/disable',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/enable',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.links.send': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/send',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.links.copy': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/copy',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.identifiers.update': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/identifiers',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.passkeys.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/passkeys/{credentialId}',
    pathParameters: ['realmId', 'userId', 'credentialId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      credentialId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.totp.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/totp',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.linkedAccounts.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts/{credentialId}',
    pathParameters: ['realmId', 'userId', 'credentialId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      credentialId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.recoveryCodes.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/recovery-codes',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.idJagSubjects.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.idJagSubjects.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects/{credentialId}',
    pathParameters: ['realmId', 'userId', 'credentialId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      credentialId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'idJagSubjects.imports.plan': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'idJagSubjects.imports.apply': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports/apply',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.sessions.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.sessions.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/{sessionId}',
    pathParameters: ['realmId', 'userId', 'sessionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      sessionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'users.sessions.revokeAll': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/revoke-all',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.consents.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/consents',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.consents.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/consents/{consentId}',
    pathParameters: ['realmId', 'userId', 'consentId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      consentId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'users.linkedAccounts.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.export': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/export',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.requiredActions.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.requiredActions.add': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.requiredActions.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions/{action}',
    pathParameters: ['realmId', 'userId', 'action'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'groups.requiredActionJobs.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs',
    pathParameters: ['realmId', 'groupId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [202],
    empty: [],
  },
  'groups.requiredActionJobs.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs/{jobId}',
    pathParameters: ['realmId', 'groupId', 'jobId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      jobId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'q'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'clients.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'clients.preview': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/preview',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/merge-patch+json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/enable',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/disable',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.secrets.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.secrets.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'clients.secrets.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets/{secretId}',
    pathParameters: ['realmId', 'clientId', 'secretId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      secretId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'clients.refreshFamilies.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.refreshFamilies.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families/{familyId}',
    pathParameters: ['realmId', 'clientId', 'familyId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      familyId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'clients.sessions.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.sessions.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/{sessionId}',
    pathParameters: ['realmId', 'clientId', 'sessionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      sessionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'clients.sessions.revokeAll': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/revoke-all',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.logo.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.logo.put': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.logo.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'cimd.validate': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/cimd/validate',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'search.run': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/search',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['q', 'limit'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'tokens.inspect': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/tokens/inspect',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'resourceServers.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'status'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'resourceServers.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'resourceServers.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}',
    pathParameters: ['realmId', 'resourceServerId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      resourceServerId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'resourceServers.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}',
    pathParameters: ['realmId', 'resourceServerId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      resourceServerId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'resourceServers.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}',
    pathParameters: ['realmId', 'resourceServerId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      resourceServerId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'resourceServers.preview': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}/preview',
    pathParameters: ['realmId', 'resourceServerId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      resourceServerId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/merge-patch+json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'scopes.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'scopes.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'scopes.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}',
    pathParameters: ['realmId', 'scopeId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      scopeId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'scopes.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}',
    pathParameters: ['realmId', 'scopeId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      scopeId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'scopes.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}',
    pathParameters: ['realmId', 'scopeId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      scopeId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'scopes.preview': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}/preview',
    pathParameters: ['realmId', 'scopeId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      scopeId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/merge-patch+json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'mappers.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'client_id', 'scope'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'mappers.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'mappers.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}',
    pathParameters: ['realmId', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'mappers.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}',
    pathParameters: ['realmId', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'mappers.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}',
    pathParameters: ['realmId', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'mappers.dryRun': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/mappers/dry-run',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'upstreamProviders.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'upstreamProviders.reorder': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/order',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/enable',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/disable',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.test': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/test',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.mappers.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.mappers.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers',
    pathParameters: ['realmId', 'provider'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'upstreamProviders.mappers.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}',
    pathParameters: ['realmId', 'provider', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.mappers.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}',
    pathParameters: ['realmId', 'provider', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'upstreamProviders.mappers.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}',
    pathParameters: ['realmId', 'provider', 'mapperId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      provider: '^[a-z][a-z0-9_]{0,62}$',
      mapperId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'roles.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/roles',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'client_id'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'roles.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/roles',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'roles.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/roles/{roleId}',
    pathParameters: ['realmId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'roles.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/roles/{roleId}',
    pathParameters: ['realmId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'roles.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/roles/{roleId}',
    pathParameters: ['realmId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'users.roles.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/roles',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.roles.assign': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId}',
    pathParameters: ['realmId', 'userId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.roles.remove': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId}',
    pathParameters: ['realmId', 'userId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/groups',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/groups',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'groups.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}',
    pathParameters: ['realmId', 'groupId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}',
    pathParameters: ['realmId', 'groupId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}',
    pathParameters: ['realmId', 'groupId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'groups.roles.assign': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}',
    pathParameters: ['realmId', 'groupId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.roles.remove': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}',
    pathParameters: ['realmId', 'groupId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.members.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members',
    pathParameters: ['realmId', 'groupId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.members.add': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId}',
    pathParameters: ['realmId', 'groupId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'groups.members.remove': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId}',
    pathParameters: ['realmId', 'groupId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      groupId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.serviceAccountRoles.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles',
    pathParameters: ['realmId', 'clientId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.serviceAccountRoles.assign': {
    method: 'PUT',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles/{roleId}',
    pathParameters: ['realmId', 'clientId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'clients.serviceAccountRoles.remove': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles/{roleId}',
    pathParameters: ['realmId', 'clientId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      clientId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.imports.plan': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/imports',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.imports.apply': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/imports/apply',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.export': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/realm-file',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'webhooks.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'webhooks.rotateSecret': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/rotate-secret',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.test': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/test',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [202],
    empty: [],
  },
  'webhooks.deliveries.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries',
    pathParameters: ['realmId', 'subscriptionId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'status', 'eventType'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'webhooks.deliveries.redeliver': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries/{deliveryId}/redeliver',
    pathParameters: ['realmId', 'subscriptionId', 'deliveryId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      subscriptionId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      deliveryId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [202],
    empty: [],
  },
  'eventTypes.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/event-types',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'category'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'eventRetention.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/event-retention',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'events.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/events',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [
      'limit',
      'cursor',
      'type',
      'category',
      'subject',
      'client',
      'from',
      'to',
      'actor',
      'ip',
      'target',
    ],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'admins.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/admins',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'admins.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/admins',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'admins.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/admins/{accountId}',
    pathParameters: ['realmId', 'accountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      accountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'admins.credentials.update': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/admins/{accountId}/credentials',
    pathParameters: ['realmId', 'accountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      accountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'adminGrants.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants',
    pathParameters: ['realmId', 'accountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      accountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'adminGrants.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants/{grantId}',
    pathParameters: ['realmId', 'accountId', 'grantId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      accountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      grantId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'adminRoles.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/admin-roles',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'adminRoles.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/admin-roles',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'adminRoles.update': {
    method: 'PATCH',
    path: '/admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId}',
    pathParameters: ['realmId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/merge-patch+json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'adminRoles.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId}',
    pathParameters: ['realmId', 'roleId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      roleId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'serviceAccounts.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/service-accounts',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'serviceAccounts.create': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/service-accounts',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [201],
    empty: [],
  },
  'serviceAccounts.delete': {
    method: 'DELETE',
    path: '/admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}',
    pathParameters: ['realmId', 'serviceAccountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      serviceAccountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [204],
    empty: [204],
  },
  'serviceAccounts.disable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/disable',
    pathParameters: ['realmId', 'serviceAccountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      serviceAccountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'serviceAccounts.enable': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/enable',
    pathParameters: ['realmId', 'serviceAccountId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      serviceAccountId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'serverInfo.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/server-info',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'keys.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/keys',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'keys.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/keys/{kid}',
    pathParameters: ['realmId', 'kid'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      kid: '^[\\x21-\\x7e]+$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'keys.rotate': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/keys/{kid}/rotate',
    pathParameters: ['realmId', 'kid'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      kid: '^[\\x21-\\x7e]+$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'keys.retire': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/keys/{kid}/retire',
    pathParameters: ['realmId', 'kid'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      kid: '^[\\x21-\\x7e]+$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.sessions.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/sessions',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor', 'state'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'realms.sessions.revokeAll': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/sessions/revoke-all',
    pathParameters: ['realmId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [202],
    empty: [],
  },
  'realms.sessionRevocations.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/session-revocations/{revocationId}',
    pathParameters: ['realmId', 'revocationId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      revocationId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'users.agents.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/users/{userId}/agents',
    pathParameters: ['realmId', 'userId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      userId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'agents.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/agents/{agentId}',
    pathParameters: ['realmId', 'agentId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      agentId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'agents.sessions.list': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/agents/{agentId}/sessions',
    pathParameters: ['realmId', 'agentId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      agentId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'agents.avatar.get': {
    method: 'GET',
    path: '/admin/v1-rc.0/realms/{realmId}/agents/{agentId}/avatar',
    pathParameters: ['realmId', 'agentId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      agentId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    security: false,
    deprecated: false,
    success: [200],
    empty: [],
  },
  'agents.revoke': {
    method: 'POST',
    path: '/admin/v1-rc.0/realms/{realmId}/agents/{agentId}/revoke',
    pathParameters: ['realmId', 'agentId'],
    pathPatterns: {
      realmId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
      agentId:
        '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$',
    },
    query: [],
    headers: ['if-match'],
    bodyMediaType: 'application/json',
    security: true,
    deprecated: false,
    success: [200],
    empty: [],
  },
} as const;

/** The list operations whose pages are a stream's: their `nextCursor` is never `null`, so their pages have no last one. */
export const STREAM_OPERATIONS = ['events.list'] as const;

/** One function per operation, grouped by the segments of its id. */
export function operationFunctions(call: OperationCaller) {
  return {
    approvals: {
      /**
       * File an approval for one request of a security operation: `approvals.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['approvals.create']['request'],
        init?: SecurityCallInit
      ) => call('approvals.create', request, init),
      /**
       * List the approval requests the caller may read: `approvals.list`.
       */
      list: (
        request: AdminOperations['approvals.list']['request'],
        init?: CallInit
      ) => call('approvals.list', request, init),
      /**
       * Read an approval request: `approvals.get`.
       */
      get: (
        request: AdminOperations['approvals.get']['request'],
        init?: CallInit
      ) => call('approvals.get', request, init),
      /**
       * Withdraw an approval request the caller filed: `approvals.cancel`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      cancel: (
        request: AdminOperations['approvals.cancel']['request'],
        init?: SecurityCallInit
      ) => call('approvals.cancel', request, init),
    },
    securityOperations: {
      /**
       * List the server's security operations: `securityOperations.list`.
       */
      list: (
        request: AdminOperations['securityOperations.list']['request'],
        init?: CallInit
      ) => call('securityOperations.list', request, init),
    },
    secrets: {
      /**
       * Seal a value for a security operation's secret member in the realm: `secrets.seal`.
       */
      seal: (
        request: AdminOperations['secrets.seal']['request'],
        init?: CallInit
      ) => call('secrets.seal', request, init),
    },
    realms: {
      /**
       * Read a realm and its policies: `realms.get`.
       */
      get: (
        request: AdminOperations['realms.get']['request'],
        init?: CallInit
      ) => call('realms.get', request, init),
      /**
       * Delete a realm: `realms.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['realms.delete']['request'],
        init?: SecurityCallInit
      ) => call('realms.delete', request, init),
      policies: {
        /**
         * Change a realm's policies: `realms.policies.update`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        update: (
          request: AdminOperations['realms.policies.update']['request'],
          init?: SecurityCallInit
        ) => call('realms.policies.update', request, init),
        /**
         * Preview a change of a realm's policies: `realms.policies.preview`.
         */
        preview: (
          request: AdminOperations['realms.policies.preview']['request'],
          init?: CallInit
        ) => call('realms.policies.preview', request, init),
      },
      /**
       * List the deployment's realms: `realms.list`.
       */
      list: (
        request: AdminOperations['realms.list']['request'],
        init?: CallInit
      ) => call('realms.list', request, init),
      /**
       * Create a realm: `realms.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['realms.create']['request'],
        init?: SecurityCallInit
      ) => call('realms.create', request, init),
      /**
       * Disable a realm: `realms.disable`.
       */
      disable: (
        request: AdminOperations['realms.disable']['request'],
        init?: CallInit
      ) => call('realms.disable', request, init),
      /**
       * Enable a realm: `realms.enable`.
       */
      enable: (
        request: AdminOperations['realms.enable']['request'],
        init?: CallInit
      ) => call('realms.enable', request, init),
      hosts: {
        /**
         * Add an endpoint host to a realm: `realms.hosts.add`.
         */
        add: (
          request: AdminOperations['realms.hosts.add']['request'],
          init?: CallInit
        ) => call('realms.hosts.add', request, init),
        /**
         * Remove an endpoint host from a realm: `realms.hosts.remove`.
         */
        remove: (
          request: AdminOperations['realms.hosts.remove']['request'],
          init?: CallInit
        ) => call('realms.hosts.remove', request, init),
      },
      sandbox: {
        /**
         * Create a live realm's sandbox realm: `realms.sandbox.create`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        create: (
          request: AdminOperations['realms.sandbox.create']['request'],
          init?: SecurityCallInit
        ) => call('realms.sandbox.create', request, init),
        /**
         * Read a realm's sandbox pairing: `realms.sandbox.get`.
         */
        get: (
          request: AdminOperations['realms.sandbox.get']['request'],
          init?: CallInit
        ) => call('realms.sandbox.get', request, init),
      },
      operator: {
        /**
         * Split the operator realm from the default realm: `realms.operator.split`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        split: (
          request: AdminOperations['realms.operator.split']['request'],
          init?: SecurityCallInit
        ) => call('realms.operator.split', request, init),
      },
      brand: {
        logos: {
          /**
           * List a realm's brand logos: `realms.brand.logos.list`.
           */
          list: (
            request: AdminOperations['realms.brand.logos.list']['request'],
            init?: CallInit
          ) => call('realms.brand.logos.list', request, init),
          /**
           * Read a realm's brand logo: `realms.brand.logos.get`.
           */
          get: (
            request: AdminOperations['realms.brand.logos.get']['request'],
            init?: CallInit
          ) => call('realms.brand.logos.get', request, init),
          /**
           * Upload a realm's brand logo: `realms.brand.logos.put`.
           */
          put: (
            request: AdminOperations['realms.brand.logos.put']['request'],
            init?: CallInit
          ) => call('realms.brand.logos.put', request, init),
          /**
           * Delete a realm's brand logo: `realms.brand.logos.delete`.
           */
          delete: (
            request: AdminOperations['realms.brand.logos.delete']['request'],
            init?: CallInit
          ) => call('realms.brand.logos.delete', request, init),
        },
      },
      imports: {
        /**
         * Plan the import of a realm file: `realms.imports.plan`.
         */
        plan: (
          request: AdminOperations['realms.imports.plan']['request'],
          init?: CallInit
        ) => call('realms.imports.plan', request, init),
        /**
         * Apply the import of a realm file: `realms.imports.apply`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        apply: (
          request: AdminOperations['realms.imports.apply']['request'],
          init?: SecurityCallInit
        ) => call('realms.imports.apply', request, init),
      },
      /**
       * Export a realm as a realm file: `realms.export`.
       */
      export: (
        request: AdminOperations['realms.export']['request'],
        init?: CallInit
      ) => call('realms.export', request, init),
      sessions: {
        /**
         * List a realm's sessions: `realms.sessions.list`.
         */
        list: (
          request: AdminOperations['realms.sessions.list']['request'],
          init?: CallInit
        ) => call('realms.sessions.list', request, init),
        /**
         * Sign a whole realm out: `realms.sessions.revokeAll`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        revokeAll: (
          request: AdminOperations['realms.sessions.revokeAll']['request'],
          init?: SecurityCallInit
        ) => call('realms.sessions.revokeAll', request, init),
      },
      sessionRevocations: {
        /**
         * Read a realm-wide sign-out: `realms.sessionRevocations.get`.
         */
        get: (
          request: AdminOperations['realms.sessionRevocations.get']['request'],
          init?: CallInit
        ) => call('realms.sessionRevocations.get', request, init),
      },
    },
    plugins: {
      /**
       * List the installed AuthMethod plugins and the realm's state of each: `plugins.list`.
       */
      list: (
        request: AdminOperations['plugins.list']['request'],
        init?: CallInit
      ) => call('plugins.list', request, init),
      /**
       * Read an installed AuthMethod plugin and the realm's state of it: `plugins.get`.
       */
      get: (
        request: AdminOperations['plugins.get']['request'],
        init?: CallInit
      ) => call('plugins.get', request, init),
      /**
       * Replace an AuthMethod plugin's configuration in the realm: `plugins.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['plugins.update']['request'],
        init?: SecurityCallInit
      ) => call('plugins.update', request, init),
      /**
       * Enable an AuthMethod plugin in the realm: `plugins.enable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      enable: (
        request: AdminOperations['plugins.enable']['request'],
        init?: SecurityCallInit
      ) => call('plugins.enable', request, init),
      /**
       * Disable an AuthMethod plugin in the realm: `plugins.disable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      disable: (
        request: AdminOperations['plugins.disable']['request'],
        init?: SecurityCallInit
      ) => call('plugins.disable', request, init),
      keys: {
        /**
         * Import a provider-issued private key as an AuthMethod plugin's client-assertion key: `plugins.keys.import`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        import: (
          request: AdminOperations['plugins.keys.import']['request'],
          init?: SecurityCallInit
        ) => call('plugins.keys.import', request, init),
        /**
         * Switch an AuthMethod plugin's client assertions to its next key: `plugins.keys.activate`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        activate: (
          request: AdminOperations['plugins.keys.activate']['request'],
          init?: SecurityCallInit
        ) => call('plugins.keys.activate', request, init),
      },
    },
    users: {
      /**
       * Verify an account as the operator: `users.verify`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      verify: (
        request: AdminOperations['users.verify']['request'],
        init?: SecurityCallInit
      ) => call('users.verify', request, init),
      /**
       * Delete an account: `users.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['users.delete']['request'],
        init?: SecurityCallInit
      ) => call('users.delete', request, init),
      /**
       * Read an account: `users.get`.
       */
      get: (
        request: AdminOperations['users.get']['request'],
        init?: CallInit
      ) => call('users.get', request, init),
      /**
       * Edit an account: `users.update`.
       */
      update: (
        request: AdminOperations['users.update']['request'],
        init?: CallInit
      ) => call('users.update', request, init),
      /**
       * List the accounts of a realm: `users.list`.
       */
      list: (
        request: AdminOperations['users.list']['request'],
        init?: CallInit
      ) => call('users.list', request, init),
      /**
       * Create an account by invitation: `users.create`.
       */
      create: (
        request: AdminOperations['users.create']['request'],
        init?: CallInit
      ) => call('users.create', request, init),
      /**
       * Disable an account: `users.disable`.
       */
      disable: (
        request: AdminOperations['users.disable']['request'],
        init?: CallInit
      ) => call('users.disable', request, init),
      /**
       * Enable an account: `users.enable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      enable: (
        request: AdminOperations['users.enable']['request'],
        init?: SecurityCallInit
      ) => call('users.enable', request, init),
      links: {
        /**
         * Mail a set-up or reset link to an account's contact address: `users.links.send`.
         */
        send: (
          request: AdminOperations['users.links.send']['request'],
          init?: CallInit
        ) => call('users.links.send', request, init),
        /**
         * Copy a one-time set-up or reset link: `users.links.copy`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        copy: (
          request: AdminOperations['users.links.copy']['request'],
          init?: SecurityCallInit
        ) => call('users.links.copy', request, init),
      },
      identifiers: {
        /**
         * Change an account's email address: `users.identifiers.update`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        update: (
          request: AdminOperations['users.identifiers.update']['request'],
          init?: SecurityCallInit
        ) => call('users.identifiers.update', request, init),
      },
      passkeys: {
        /**
         * Remove a passkey from an account: `users.passkeys.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['users.passkeys.delete']['request'],
          init?: SecurityCallInit
        ) => call('users.passkeys.delete', request, init),
      },
      totp: {
        /**
         * Remove an account's authenticator app: `users.totp.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['users.totp.delete']['request'],
          init?: SecurityCallInit
        ) => call('users.totp.delete', request, init),
      },
      linkedAccounts: {
        /**
         * Unlink an upstream or wallet account from an account: `users.linkedAccounts.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['users.linkedAccounts.delete']['request'],
          init?: SecurityCallInit
        ) => call('users.linkedAccounts.delete', request, init),
        /**
         * List an account's linked accounts: `users.linkedAccounts.list`.
         */
        list: (
          request: AdminOperations['users.linkedAccounts.list']['request'],
          init?: CallInit
        ) => call('users.linkedAccounts.list', request, init),
      },
      recoveryCodes: {
        /**
         * Remove an account's recovery codes: `users.recoveryCodes.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['users.recoveryCodes.delete']['request'],
          init?: SecurityCallInit
        ) => call('users.recoveryCodes.delete', request, init),
      },
      idJagSubjects: {
        /**
         * Link an enterprise subject to an account: `users.idJagSubjects.create`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        create: (
          request: AdminOperations['users.idJagSubjects.create']['request'],
          init?: SecurityCallInit
        ) => call('users.idJagSubjects.create', request, init),
        /**
         * Unlink an enterprise subject from an account: `users.idJagSubjects.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['users.idJagSubjects.delete']['request'],
          init?: SecurityCallInit
        ) => call('users.idJagSubjects.delete', request, init),
      },
      sessions: {
        /**
         * List an account's sessions: `users.sessions.list`.
         */
        list: (
          request: AdminOperations['users.sessions.list']['request'],
          init?: CallInit
        ) => call('users.sessions.list', request, init),
        /**
         * End one session of an account: `users.sessions.delete`.
         */
        delete: (
          request: AdminOperations['users.sessions.delete']['request'],
          init?: CallInit
        ) => call('users.sessions.delete', request, init),
        /**
         * Sign an account out everywhere: `users.sessions.revokeAll`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        revokeAll: (
          request: AdminOperations['users.sessions.revokeAll']['request'],
          init?: SecurityCallInit
        ) => call('users.sessions.revokeAll', request, init),
      },
      consents: {
        /**
         * List an account's consents: `users.consents.list`.
         */
        list: (
          request: AdminOperations['users.consents.list']['request'],
          init?: CallInit
        ) => call('users.consents.list', request, init),
        /**
         * Revoke one consent of an account: `users.consents.delete`.
         */
        delete: (
          request: AdminOperations['users.consents.delete']['request'],
          init?: CallInit
        ) => call('users.consents.delete', request, init),
      },
      /**
       * Export an account's data: `users.export`.
       */
      export: (
        request: AdminOperations['users.export']['request'],
        init?: CallInit
      ) => call('users.export', request, init),
      requiredActions: {
        /**
         * List an account's required actions: `users.requiredActions.list`.
         */
        list: (
          request: AdminOperations['users.requiredActions.list']['request'],
          init?: CallInit
        ) => call('users.requiredActions.list', request, init),
        /**
         * Require an action of an account: `users.requiredActions.add`.
         */
        add: (
          request: AdminOperations['users.requiredActions.add']['request'],
          init?: CallInit
        ) => call('users.requiredActions.add', request, init),
        /**
         * Clear an account's required action: `users.requiredActions.delete`.
         */
        delete: (
          request: AdminOperations['users.requiredActions.delete']['request'],
          init?: CallInit
        ) => call('users.requiredActions.delete', request, init),
      },
      roles: {
        /**
         * Read what an account holds: `users.roles.list`.
         */
        list: (
          request: AdminOperations['users.roles.list']['request'],
          init?: CallInit
        ) => call('users.roles.list', request, init),
        /**
         * Assign a role to an account: `users.roles.assign`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        assign: (
          request: AdminOperations['users.roles.assign']['request'],
          init?: SecurityCallInit
        ) => call('users.roles.assign', request, init),
        /**
         * Remove a role from an account: `users.roles.remove`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        remove: (
          request: AdminOperations['users.roles.remove']['request'],
          init?: SecurityCallInit
        ) => call('users.roles.remove', request, init),
      },
      agents: {
        /**
         * List a user's agents: `users.agents.list`.
         */
        list: (
          request: AdminOperations['users.agents.list']['request'],
          init?: CallInit
        ) => call('users.agents.list', request, init),
      },
    },
    idJagSubjects: {
      imports: {
        /**
         * Plan an import of enterprise subject links: `idJagSubjects.imports.plan`.
         */
        plan: (
          request: AdminOperations['idJagSubjects.imports.plan']['request'],
          init?: CallInit
        ) => call('idJagSubjects.imports.plan', request, init),
        /**
         * Apply an import of enterprise subject links: `idJagSubjects.imports.apply`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        apply: (
          request: AdminOperations['idJagSubjects.imports.apply']['request'],
          init?: SecurityCallInit
        ) => call('idJagSubjects.imports.apply', request, init),
      },
    },
    groups: {
      requiredActionJobs: {
        /**
         * Require an action of every member of a group: `groups.requiredActionJobs.create`.
         */
        create: (
          request: AdminOperations['groups.requiredActionJobs.create']['request'],
          init?: CallInit
        ) => call('groups.requiredActionJobs.create', request, init),
        /**
         * Read a group's required-action job: `groups.requiredActionJobs.get`.
         */
        get: (
          request: AdminOperations['groups.requiredActionJobs.get']['request'],
          init?: CallInit
        ) => call('groups.requiredActionJobs.get', request, init),
      },
      /**
       * List the groups of a realm: `groups.list`.
       */
      list: (
        request: AdminOperations['groups.list']['request'],
        init?: CallInit
      ) => call('groups.list', request, init),
      /**
       * Create a group: `groups.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['groups.create']['request'],
        init?: SecurityCallInit
      ) => call('groups.create', request, init),
      /**
       * Read a group: `groups.get`.
       */
      get: (
        request: AdminOperations['groups.get']['request'],
        init?: CallInit
      ) => call('groups.get', request, init),
      /**
       * Change a group: `groups.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['groups.update']['request'],
        init?: SecurityCallInit
      ) => call('groups.update', request, init),
      /**
       * Delete a group: `groups.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['groups.delete']['request'],
        init?: SecurityCallInit
      ) => call('groups.delete', request, init),
      roles: {
        /**
         * Make a group carry a role: `groups.roles.assign`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        assign: (
          request: AdminOperations['groups.roles.assign']['request'],
          init?: SecurityCallInit
        ) => call('groups.roles.assign', request, init),
        /**
         * Make a group stop carrying a role: `groups.roles.remove`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        remove: (
          request: AdminOperations['groups.roles.remove']['request'],
          init?: SecurityCallInit
        ) => call('groups.roles.remove', request, init),
      },
      members: {
        /**
         * List the members of a group: `groups.members.list`.
         */
        list: (
          request: AdminOperations['groups.members.list']['request'],
          init?: CallInit
        ) => call('groups.members.list', request, init),
        /**
         * Add an account to a group: `groups.members.add`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        add: (
          request: AdminOperations['groups.members.add']['request'],
          init?: SecurityCallInit
        ) => call('groups.members.add', request, init),
        /**
         * Take an account out of a group: `groups.members.remove`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        remove: (
          request: AdminOperations['groups.members.remove']['request'],
          init?: SecurityCallInit
        ) => call('groups.members.remove', request, init),
      },
    },
    clients: {
      /**
       * List the clients of a realm: `clients.list`.
       */
      list: (
        request: AdminOperations['clients.list']['request'],
        init?: CallInit
      ) => call('clients.list', request, init),
      /**
       * Register a client: `clients.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['clients.create']['request'],
        init?: SecurityCallInit
      ) => call('clients.create', request, init),
      /**
       * Read a client: `clients.get`.
       */
      get: (
        request: AdminOperations['clients.get']['request'],
        init?: CallInit
      ) => call('clients.get', request, init),
      /**
       * Change a client: `clients.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['clients.update']['request'],
        init?: SecurityCallInit
      ) => call('clients.update', request, init),
      /**
       * Delete a client: `clients.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['clients.delete']['request'],
        init?: SecurityCallInit
      ) => call('clients.delete', request, init),
      /**
       * Preview a change of a client: `clients.preview`.
       */
      preview: (
        request: AdminOperations['clients.preview']['request'],
        init?: CallInit
      ) => call('clients.preview', request, init),
      /**
       * Enable a client: `clients.enable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      enable: (
        request: AdminOperations['clients.enable']['request'],
        init?: SecurityCallInit
      ) => call('clients.enable', request, init),
      /**
       * Suspend a client: `clients.disable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      disable: (
        request: AdminOperations['clients.disable']['request'],
        init?: SecurityCallInit
      ) => call('clients.disable', request, init),
      secrets: {
        /**
         * List a client's secrets: `clients.secrets.list`.
         */
        list: (
          request: AdminOperations['clients.secrets.list']['request'],
          init?: CallInit
        ) => call('clients.secrets.list', request, init),
        /**
         * Add a secret to a client: `clients.secrets.create`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        create: (
          request: AdminOperations['clients.secrets.create']['request'],
          init?: SecurityCallInit
        ) => call('clients.secrets.create', request, init),
        /**
         * Retire a client's secret: `clients.secrets.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['clients.secrets.delete']['request'],
          init?: SecurityCallInit
        ) => call('clients.secrets.delete', request, init),
      },
      refreshFamilies: {
        /**
         * List a client's refresh families: `clients.refreshFamilies.list`.
         */
        list: (
          request: AdminOperations['clients.refreshFamilies.list']['request'],
          init?: CallInit
        ) => call('clients.refreshFamilies.list', request, init),
        /**
         * Revoke one of a client's refresh families: `clients.refreshFamilies.delete`.
         */
        delete: (
          request: AdminOperations['clients.refreshFamilies.delete']['request'],
          init?: CallInit
        ) => call('clients.refreshFamilies.delete', request, init),
      },
      sessions: {
        /**
         * List a client's sessions: `clients.sessions.list`.
         */
        list: (
          request: AdminOperations['clients.sessions.list']['request'],
          init?: CallInit
        ) => call('clients.sessions.list', request, init),
        /**
         * End a client's part of a session: `clients.sessions.delete`.
         */
        delete: (
          request: AdminOperations['clients.sessions.delete']['request'],
          init?: CallInit
        ) => call('clients.sessions.delete', request, init),
        /**
         * Revoke every session and refresh family of a client: `clients.sessions.revokeAll`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        revokeAll: (
          request: AdminOperations['clients.sessions.revokeAll']['request'],
          init?: SecurityCallInit
        ) => call('clients.sessions.revokeAll', request, init),
      },
      logo: {
        /**
         * Read a client's logo: `clients.logo.get`.
         */
        get: (
          request: AdminOperations['clients.logo.get']['request'],
          init?: CallInit
        ) => call('clients.logo.get', request, init),
        /**
         * Upload a client's logo: `clients.logo.put`.
         */
        put: (
          request: AdminOperations['clients.logo.put']['request'],
          init?: CallInit
        ) => call('clients.logo.put', request, init),
        /**
         * Delete a client's logo: `clients.logo.delete`.
         */
        delete: (
          request: AdminOperations['clients.logo.delete']['request'],
          init?: CallInit
        ) => call('clients.logo.delete', request, init),
      },
      serviceAccountRoles: {
        /**
         * Read the roles of a client’s service account: `clients.serviceAccountRoles.list`.
         */
        list: (
          request: AdminOperations['clients.serviceAccountRoles.list']['request'],
          init?: CallInit
        ) => call('clients.serviceAccountRoles.list', request, init),
        /**
         * Assign a role to a client’s service account: `clients.serviceAccountRoles.assign`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        assign: (
          request: AdminOperations['clients.serviceAccountRoles.assign']['request'],
          init?: SecurityCallInit
        ) => call('clients.serviceAccountRoles.assign', request, init),
        /**
         * Remove a role from a client’s service account: `clients.serviceAccountRoles.remove`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        remove: (
          request: AdminOperations['clients.serviceAccountRoles.remove']['request'],
          init?: SecurityCallInit
        ) => call('clients.serviceAccountRoles.remove', request, init),
      },
    },
    cimd: {
      /**
       * Validate a client metadata document: `cimd.validate`.
       */
      validate: (
        request: AdminOperations['cimd.validate']['request'],
        init?: CallInit
      ) => call('cimd.validate', request, init),
    },
    search: {
      /**
       * Search the realm: `search.run`.
       */
      run: (
        request: AdminOperations['search.run']['request'],
        init?: CallInit
      ) => call('search.run', request, init),
    },
    tokens: {
      /**
       * Inspect a token: `tokens.inspect`.
       */
      inspect: (
        request: AdminOperations['tokens.inspect']['request'],
        init?: CallInit
      ) => call('tokens.inspect', request, init),
    },
    resourceServers: {
      /**
       * List the resource servers of a realm: `resourceServers.list`.
       */
      list: (
        request: AdminOperations['resourceServers.list']['request'],
        init?: CallInit
      ) => call('resourceServers.list', request, init),
      /**
       * Register a resource server: `resourceServers.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['resourceServers.create']['request'],
        init?: SecurityCallInit
      ) => call('resourceServers.create', request, init),
      /**
       * Read a resource server: `resourceServers.get`.
       */
      get: (
        request: AdminOperations['resourceServers.get']['request'],
        init?: CallInit
      ) => call('resourceServers.get', request, init),
      /**
       * Change a resource server: `resourceServers.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['resourceServers.update']['request'],
        init?: SecurityCallInit
      ) => call('resourceServers.update', request, init),
      /**
       * Delete a resource server: `resourceServers.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['resourceServers.delete']['request'],
        init?: SecurityCallInit
      ) => call('resourceServers.delete', request, init),
      /**
       * Preview a change of a resource server: `resourceServers.preview`.
       */
      preview: (
        request: AdminOperations['resourceServers.preview']['request'],
        init?: CallInit
      ) => call('resourceServers.preview', request, init),
    },
    scopes: {
      /**
       * List the scopes of a realm’s catalog: `scopes.list`.
       */
      list: (
        request: AdminOperations['scopes.list']['request'],
        init?: CallInit
      ) => call('scopes.list', request, init),
      /**
       * Add a scope to the catalog: `scopes.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['scopes.create']['request'],
        init?: SecurityCallInit
      ) => call('scopes.create', request, init),
      /**
       * Read a scope of the catalog: `scopes.get`.
       */
      get: (
        request: AdminOperations['scopes.get']['request'],
        init?: CallInit
      ) => call('scopes.get', request, init),
      /**
       * Change a scope of the catalog: `scopes.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['scopes.update']['request'],
        init?: SecurityCallInit
      ) => call('scopes.update', request, init),
      /**
       * Remove a scope from the catalog: `scopes.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['scopes.delete']['request'],
        init?: SecurityCallInit
      ) => call('scopes.delete', request, init),
      /**
       * Preview a change of a scope of the catalog: `scopes.preview`.
       */
      preview: (
        request: AdminOperations['scopes.preview']['request'],
        init?: CallInit
      ) => call('scopes.preview', request, init),
    },
    mappers: {
      /**
       * List the token mappers of a client or a scope: `mappers.list`.
       */
      list: (
        request: AdminOperations['mappers.list']['request'],
        init?: CallInit
      ) => call('mappers.list', request, init),
      /**
       * Add a token mapper: `mappers.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['mappers.create']['request'],
        init?: SecurityCallInit
      ) => call('mappers.create', request, init),
      /**
       * Read a token mapper: `mappers.get`.
       */
      get: (
        request: AdminOperations['mappers.get']['request'],
        init?: CallInit
      ) => call('mappers.get', request, init),
      /**
       * Change a token mapper: `mappers.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['mappers.update']['request'],
        init?: SecurityCallInit
      ) => call('mappers.update', request, init),
      /**
       * Remove a token mapper: `mappers.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['mappers.delete']['request'],
        init?: SecurityCallInit
      ) => call('mappers.delete', request, init),
      /**
       * Dry-run a token mapper for an account: `mappers.dryRun`.
       */
      dryRun: (
        request: AdminOperations['mappers.dryRun']['request'],
        init?: CallInit
      ) => call('mappers.dryRun', request, init),
    },
    upstreamProviders: {
      /**
       * List the upstream identity providers of a realm: `upstreamProviders.list`.
       */
      list: (
        request: AdminOperations['upstreamProviders.list']['request'],
        init?: CallInit
      ) => call('upstreamProviders.list', request, init),
      /**
       * Add an upstream OpenID Connect provider: `upstreamProviders.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['upstreamProviders.create']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.create', request, init),
      /**
       * Read an upstream identity provider: `upstreamProviders.get`.
       */
      get: (
        request: AdminOperations['upstreamProviders.get']['request'],
        init?: CallInit
      ) => call('upstreamProviders.get', request, init),
      /**
       * Change an upstream identity provider: `upstreamProviders.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['upstreamProviders.update']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.update', request, init),
      /**
       * Remove an upstream identity provider: `upstreamProviders.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['upstreamProviders.delete']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.delete', request, init),
      /**
       * Set the order of the upstream identity providers: `upstreamProviders.reorder`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      reorder: (
        request: AdminOperations['upstreamProviders.reorder']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.reorder', request, init),
      /**
       * Turn on an upstream identity provider: `upstreamProviders.enable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      enable: (
        request: AdminOperations['upstreamProviders.enable']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.enable', request, init),
      /**
       * Turn off an upstream identity provider: `upstreamProviders.disable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      disable: (
        request: AdminOperations['upstreamProviders.disable']['request'],
        init?: SecurityCallInit
      ) => call('upstreamProviders.disable', request, init),
      /**
       * Test an upstream OpenID Connect provider: `upstreamProviders.test`.
       */
      test: (
        request: AdminOperations['upstreamProviders.test']['request'],
        init?: CallInit
      ) => call('upstreamProviders.test', request, init),
      mappers: {
        /**
         * List the mappers of an upstream provider: `upstreamProviders.mappers.list`.
         */
        list: (
          request: AdminOperations['upstreamProviders.mappers.list']['request'],
          init?: CallInit
        ) => call('upstreamProviders.mappers.list', request, init),
        /**
         * Add a mapper to an upstream provider: `upstreamProviders.mappers.create`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        create: (
          request: AdminOperations['upstreamProviders.mappers.create']['request'],
          init?: SecurityCallInit
        ) => call('upstreamProviders.mappers.create', request, init),
        /**
         * Read a mapper of an upstream provider: `upstreamProviders.mappers.get`.
         */
        get: (
          request: AdminOperations['upstreamProviders.mappers.get']['request'],
          init?: CallInit
        ) => call('upstreamProviders.mappers.get', request, init),
        /**
         * Change a mapper of an upstream provider: `upstreamProviders.mappers.update`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        update: (
          request: AdminOperations['upstreamProviders.mappers.update']['request'],
          init?: SecurityCallInit
        ) => call('upstreamProviders.mappers.update', request, init),
        /**
         * Remove a mapper of an upstream provider: `upstreamProviders.mappers.delete`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        delete: (
          request: AdminOperations['upstreamProviders.mappers.delete']['request'],
          init?: SecurityCallInit
        ) => call('upstreamProviders.mappers.delete', request, init),
      },
    },
    roles: {
      /**
       * List the roles of a realm: `roles.list`.
       */
      list: (
        request: AdminOperations['roles.list']['request'],
        init?: CallInit
      ) => call('roles.list', request, init),
      /**
       * Create a role: `roles.create`.
       */
      create: (
        request: AdminOperations['roles.create']['request'],
        init?: CallInit
      ) => call('roles.create', request, init),
      /**
       * Read a role: `roles.get`.
       */
      get: (
        request: AdminOperations['roles.get']['request'],
        init?: CallInit
      ) => call('roles.get', request, init),
      /**
       * Change a role: `roles.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['roles.update']['request'],
        init?: SecurityCallInit
      ) => call('roles.update', request, init),
      /**
       * Delete a role: `roles.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['roles.delete']['request'],
        init?: SecurityCallInit
      ) => call('roles.delete', request, init),
    },
    webhooks: {
      /**
       * List the webhook subscriptions of a realm: `webhooks.list`.
       */
      list: (
        request: AdminOperations['webhooks.list']['request'],
        init?: CallInit
      ) => call('webhooks.list', request, init),
      /**
       * Add a webhook subscription: `webhooks.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['webhooks.create']['request'],
        init?: SecurityCallInit
      ) => call('webhooks.create', request, init),
      /**
       * Read a webhook subscription: `webhooks.get`.
       */
      get: (
        request: AdminOperations['webhooks.get']['request'],
        init?: CallInit
      ) => call('webhooks.get', request, init),
      /**
       * Change a webhook subscription: `webhooks.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['webhooks.update']['request'],
        init?: SecurityCallInit
      ) => call('webhooks.update', request, init),
      /**
       * Delete a webhook subscription: `webhooks.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['webhooks.delete']['request'],
        init?: SecurityCallInit
      ) => call('webhooks.delete', request, init),
      /**
       * Rotate a webhook subscription's signing secret: `webhooks.rotateSecret`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      rotateSecret: (
        request: AdminOperations['webhooks.rotateSecret']['request'],
        init?: SecurityCallInit
      ) => call('webhooks.rotateSecret', request, init),
      /**
       * Send a test event to a webhook subscription: `webhooks.test`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      test: (
        request: AdminOperations['webhooks.test']['request'],
        init?: SecurityCallInit
      ) => call('webhooks.test', request, init),
      deliveries: {
        /**
         * List a webhook subscription's deliveries: `webhooks.deliveries.list`.
         */
        list: (
          request: AdminOperations['webhooks.deliveries.list']['request'],
          init?: CallInit
        ) => call('webhooks.deliveries.list', request, init),
        /**
         * Send a webhook delivery again: `webhooks.deliveries.redeliver`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        redeliver: (
          request: AdminOperations['webhooks.deliveries.redeliver']['request'],
          init?: SecurityCallInit
        ) => call('webhooks.deliveries.redeliver', request, init),
      },
    },
    eventTypes: {
      /**
       * List the event types: `eventTypes.list`.
       */
      list: (
        request: AdminOperations['eventTypes.list']['request'],
        init?: CallInit
      ) => call('eventTypes.list', request, init),
    },
    eventRetention: {
      /**
       * Read how long the realm keeps its events: `eventRetention.get`.
       */
      get: (
        request: AdminOperations['eventRetention.get']['request'],
        init?: CallInit
      ) => call('eventRetention.get', request, init),
    },
    events: {
      /**
       * Read the events of a realm: `events.list`.
       */
      list: (
        request: AdminOperations['events.list']['request'],
        init?: CallInit
      ) => call('events.list', request, init),
    },
    admins: {
      /**
       * List the realm's admins: `admins.list`.
       */
      list: (
        request: AdminOperations['admins.list']['request'],
        init?: CallInit
      ) => call('admins.list', request, init),
      /**
       * Create an admin account: `admins.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['admins.create']['request'],
        init?: SecurityCallInit
      ) => call('admins.create', request, init),
      /**
       * Delete an admin account: `admins.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['admins.delete']['request'],
        init?: SecurityCallInit
      ) => call('admins.delete', request, init),
      credentials: {
        /**
         * Change an admin account's credentials: `admins.credentials.update`.
         *
         * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
         */
        update: (
          request: AdminOperations['admins.credentials.update']['request'],
          init?: SecurityCallInit
        ) => call('admins.credentials.update', request, init),
      },
    },
    adminGrants: {
      /**
       * Grant an admin role: `adminGrants.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['adminGrants.create']['request'],
        init?: SecurityCallInit
      ) => call('adminGrants.create', request, init),
      /**
       * Remove an admin role: `adminGrants.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['adminGrants.delete']['request'],
        init?: SecurityCallInit
      ) => call('adminGrants.delete', request, init),
    },
    adminRoles: {
      /**
       * List the realm's custom admin roles: `adminRoles.list`.
       */
      list: (
        request: AdminOperations['adminRoles.list']['request'],
        init?: CallInit
      ) => call('adminRoles.list', request, init),
      /**
       * Create a custom admin role: `adminRoles.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['adminRoles.create']['request'],
        init?: SecurityCallInit
      ) => call('adminRoles.create', request, init),
      /**
       * Change a custom admin role: `adminRoles.update`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      update: (
        request: AdminOperations['adminRoles.update']['request'],
        init?: SecurityCallInit
      ) => call('adminRoles.update', request, init),
      /**
       * Delete a custom admin role: `adminRoles.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['adminRoles.delete']['request'],
        init?: SecurityCallInit
      ) => call('adminRoles.delete', request, init),
    },
    serviceAccounts: {
      /**
       * List the operator realm's service accounts: `serviceAccounts.list`.
       */
      list: (
        request: AdminOperations['serviceAccounts.list']['request'],
        init?: CallInit
      ) => call('serviceAccounts.list', request, init),
      /**
       * Create a service account: `serviceAccounts.create`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      create: (
        request: AdminOperations['serviceAccounts.create']['request'],
        init?: SecurityCallInit
      ) => call('serviceAccounts.create', request, init),
      /**
       * Delete a service account: `serviceAccounts.delete`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      delete: (
        request: AdminOperations['serviceAccounts.delete']['request'],
        init?: SecurityCallInit
      ) => call('serviceAccounts.delete', request, init),
      /**
       * Disable a service account: `serviceAccounts.disable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      disable: (
        request: AdminOperations['serviceAccounts.disable']['request'],
        init?: SecurityCallInit
      ) => call('serviceAccounts.disable', request, init),
      /**
       * Enable a service account: `serviceAccounts.enable`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      enable: (
        request: AdminOperations['serviceAccounts.enable']['request'],
        init?: SecurityCallInit
      ) => call('serviceAccounts.enable', request, init),
    },
    serverInfo: {
      /**
       * Read what describes the deployment: `serverInfo.get`.
       */
      get: (
        request: AdminOperations['serverInfo.get']['request'],
        init?: CallInit
      ) => call('serverInfo.get', request, init),
    },
    keys: {
      /**
       * List a realm's keys: `keys.list`.
       */
      list: (
        request: AdminOperations['keys.list']['request'],
        init?: CallInit
      ) => call('keys.list', request, init),
      /**
       * Read one key of a realm: `keys.get`.
       */
      get: (request: AdminOperations['keys.get']['request'], init?: CallInit) =>
        call('keys.get', request, init),
      /**
       * Rotate a key before it is due: `keys.rotate`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      rotate: (
        request: AdminOperations['keys.rotate']['request'],
        init?: SecurityCallInit
      ) => call('keys.rotate', request, init),
      /**
       * Retire a key in an emergency: `keys.retire`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      retire: (
        request: AdminOperations['keys.retire']['request'],
        init?: SecurityCallInit
      ) => call('keys.retire', request, init),
    },
    agents: {
      /**
       * Read an agent: `agents.get`.
       */
      get: (
        request: AdminOperations['agents.get']['request'],
        init?: CallInit
      ) => call('agents.get', request, init),
      sessions: {
        /**
         * List the live sessions of an agent: `agents.sessions.list`.
         */
        list: (
          request: AdminOperations['agents.sessions.list']['request'],
          init?: CallInit
        ) => call('agents.sessions.list', request, init),
      },
      avatar: {
        /**
         * Read an agent's picture: `agents.avatar.get`.
         */
        get: (
          request: AdminOperations['agents.avatar.get']['request'],
          init?: CallInit
        ) => call('agents.avatar.get', request, init),
      },
      /**
       * End every session of an agent: `agents.revoke`.
       *
       * A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.
       */
      revoke: (
        request: AdminOperations['agents.revoke']['request'],
        init?: SecurityCallInit
      ) => call('agents.revoke', request, init),
    },
  };
}

/** The operations, grouped by the segments of their ids. */
export type AdminOperationFunctions = ReturnType<typeof operationFunctions>;
