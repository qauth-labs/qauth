ALTER TABLE "authorization_codes" ADD COLUMN "silent_sign_in" boolean;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "silent_sign_in" boolean;