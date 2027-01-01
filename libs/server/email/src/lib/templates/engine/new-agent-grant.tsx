import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, LinkButton, Paragraph } from './layout';

/** The subject of the notice. It names no agent: a client chooses its own name. */
export const NEW_AGENT_GRANT_SUBJECT =
  'An AI agent was given access to your account';

/**
 * The agent's registration, as the consent screen names it (ADR-019 Decision
 * 6): what the server verified first, then what the client says of itself.
 */
export interface GrantedAgent {
  /** The host the server verified, such as `agent.example.com`; absent for none. */
  readonly host?: string;
  /** The name the client declared, 1 to 64 characters; absent when it shows nothing. */
  readonly name?: string;
}

/** Where the approval came from, approximately. Never an address. */
export interface GrantLocation {
  /** ISO 3166-1 alpha-2. */
  readonly country: string;
  readonly region?: string;
}

export interface NewAgentGrantEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  readonly agent: GrantedAgent;
  readonly approvedAt: Date;
  /** The browser and system it was approved in, such as `Firefox on Linux`; absent when unknown. */
  readonly device?: string;
  /** Absent when unknown. */
  readonly location?: GrantLocation;
  /** Where the account's agents are listed; absent for a realm that names no account console. */
  readonly agentsUrl?: string;
}

function agentText({ host, name }: GrantedAgent): string {
  const who = host ?? 'an app this service has not verified';
  return name === undefined ? who : `${who}, which calls itself “${name}”`;
}

const TIME = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'long',
  timeStyle: 'short',
  timeZone: 'UTC',
});

const COUNTRIES = new Intl.DisplayNames(['en'], { type: 'region' });

function placeText({ country, region }: GrantLocation): string {
  const name = COUNTRIES.of(country) ?? country;
  return region === undefined ? name : `${region}, ${name}`;
}

/**
 * "An AI agent was given access to your account" (#1688; ADR-020 §3, Emails;
 * ADR-014 §1): a person's approval started an Authority Tree. A realm may
 * switch it off. It says which agent, when, and in which browser and roughly
 * where it was approved, so that a person who did not approve it sees that.
 * It names no scope and no tree, and carries no secret.
 */
export function NewAgentGrantEmail({
  brand,
  baseUrl,
  agent,
  approvedAt,
  device,
  location,
  agentsUrl,
}: NewAgentGrantEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={NEW_AGENT_GRANT_SUBJECT}
      title={NEW_AGENT_GRANT_SUBJECT}
    >
      <Paragraph brand={brand}>
        An AI agent was just given access to the account that uses this email
        address. It can act for the account until its access ends or somebody
        removes it.
      </Paragraph>
      <Paragraph brand={brand}>
        Agent: {agentText(agent)}
        <br />
        Time: {TIME.format(approvedAt)} UTC
        {device === undefined ? null : (
          <>
            <br />
            Device: {device}
          </>
        )}
        {location === undefined ? null : (
          <>
            <br />
            Approximate location: {placeText(location)}
          </>
        )}
      </Paragraph>
      <Paragraph brand={brand}>
        If this was you, there is nothing else to do. If it was not, someone
        else can sign in to your account: remove the agent’s access, choose
        &quot;Forgot password&quot; on the sign-in page to set a new password,
        and tell the administrator of this service.
      </Paragraph>
      {agentsUrl === undefined ? null : (
        <LinkButton
          brand={brand}
          href={agentsUrl}
          label="Review agents with access"
        />
      )}
    </EngineMailLayout>
  );
}
