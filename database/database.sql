-- ====================================================================
-- KUDIX MICRO BANKING - complete database script
-- Schema version : 1.3.0
-- Works on       : MySQL 8.0.16+ and MariaDB 10.4+
-- Contents       : 137 tables, 511 foreign keys, 91 triggers, baseline data
--
-- BEFORE IMPORT: create an EMPTY database (utf8mb4_unicode_ci), select it
-- in phpMyAdmin, then import this file. See documentation/INSTALL_DATABASE.md.
-- This script never drops anything. It stops if the tables already exist.
-- It contains no passwords, API keys, tenants or customer records.
--
-- CONVENTIONS
--   * Tenant tables carry tenant_id. Foreign keys between tenant tables
--     include tenant_id, so a link across tenants is impossible.
--   * Money is DECIMAL(19,4), rates DECIMAL(9,6), accruals DECIMAL(24,10).
--     Interest and percentage rates are percentages: 3.5 means 3.5%.
--   * Date-times are UTC. Each connection must run SET time_zone = '+00:00'.
--   * Posted financial records are locked by triggers and corrected only by
--     a linked reversal. Journals stay 'posted' after being reversed.
--   * Transaction states: initiated > pending_approval > approved >
--     processing > posted > reversed; or failed / cancelled.
-- ====================================================================

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET time_zone = '+00:00';
SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';

-- --------------------------------------------------------------------
-- PLATFORM AND BILLING
-- --------------------------------------------------------------------

CREATE TABLE `schema_versions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `version` VARCHAR(20) NOT NULL,
  `description` VARCHAR(255) NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_schema_versions_version` (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Applied schema versions';

CREATE TABLE `platform_roles` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_platform_roles_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Platform role definitions';

CREATE TABLE `permissions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(80) NOT NULL,
  `module` VARCHAR(40) NOT NULL,
  `action` VARCHAR(40) NOT NULL,
  `scope` ENUM('tenant','platform') NOT NULL DEFAULT 'tenant',
  `description` VARCHAR(255) NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_permissions_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='System permission catalogue';

CREATE TABLE `platform_role_permissions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `platform_role_id` BIGINT UNSIGNED NOT NULL,
  `permission_id` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_platform_role_permissions_platform_role_id_permission_id` (`platform_role_id`,`permission_id`),
  CONSTRAINT `fk_platform_role_permissions_platform_role_id` FOREIGN KEY (`platform_role_id`) REFERENCES `platform_roles` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_platform_role_permissions_permission_id` FOREIGN KEY (`permission_id`) REFERENCES `permissions` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Permissions held by platform roles';

CREATE TABLE `platform_admins` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `platform_role_id` BIGINT UNSIGNED NOT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `email` VARCHAR(190) NOT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `password_hash` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('invited','active','suspended','archived') NOT NULL DEFAULT 'invited',
  `must_change_password` TINYINT(1) NOT NULL DEFAULT 1,
  `failed_logins` INT UNSIGNED NOT NULL DEFAULT 0,
  `locked_until` DATETIME NULL DEFAULT NULL,
  `last_login_at` DATETIME NULL DEFAULT NULL,
  `password_changed_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_platform_admins_email` (`email`),
  CONSTRAINT `fk_platform_admins_platform_role_id` FOREIGN KEY (`platform_role_id`) REFERENCES `platform_roles` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_platform_admins_active_pw` CHECK (status <> 'active' OR password_hash IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Platform staff accounts';

CREATE TABLE `platform_settings` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `setting_key` VARCHAR(80) NOT NULL,
  `setting_value` TEXT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_platform_settings_setting_key` (`setting_key`),
  CONSTRAINT `fk_platform_settings_updated_by` FOREIGN KEY (`updated_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Global platform settings';

CREATE TABLE `tenants` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(20) NOT NULL,
  `name` VARCHAR(190) NOT NULL,
  `legal_name` VARCHAR(190) NULL DEFAULT NULL,
  `registration_number` VARCHAR(60) NULL DEFAULT NULL,
  `licence_category` VARCHAR(80) NULL DEFAULT NULL,
  `licence_number` VARCHAR(60) NULL DEFAULT NULL,
  `email` VARCHAR(190) NOT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `city` VARCHAR(80) NULL DEFAULT NULL,
  `region` VARCHAR(80) NULL DEFAULT NULL,
  `country_code` CHAR(2) NOT NULL,
  `logo_path` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('pending','trial','active','grace','read_only','suspended','archived') NOT NULL DEFAULT 'pending',
  `status_reason` VARCHAR(255) NULL DEFAULT NULL,
  `onboarded_at` DATETIME NULL DEFAULT NULL,
  `archived_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tenants_code` (`code`),
  KEY `ix_tenants_status` (`status`),
  CONSTRAINT `fk_tenants_created_by` FOREIGN KEY (`created_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant institutions and lifecycle status';

CREATE TABLE `announcements` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `title` VARCHAR(190) NOT NULL,
  `body` TEXT NOT NULL,
  `severity` ENUM('info','warning','critical') NOT NULL DEFAULT 'info',
  `audience` ENUM('all','selected') NOT NULL DEFAULT 'all',
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `starts_at` DATETIME NOT NULL,
  `ends_at` DATETIME NULL DEFAULT NULL,
  `status` ENUM('draft','published','withdrawn') NOT NULL DEFAULT 'draft',
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `ix_announcements_status_starts_at` (`status`,`starts_at`),
  CONSTRAINT `fk_announcements_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_announcements_created_by` FOREIGN KEY (`created_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_announcements_target` CHECK (audience = 'all' OR tenant_id IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Notices from the platform to tenants';

CREATE TABLE `institution_emails` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `event_code` VARCHAR(60) NOT NULL,
  `recipient` VARCHAR(190) NOT NULL,
  `subject` VARCHAR(190) NOT NULL,
  `body` TEXT NOT NULL,
  `status` ENUM('queued','sending','sent','saved','failed','cancelled') NOT NULL DEFAULT 'queued',
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `due_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `next_attempt_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `server_answer` VARCHAR(500) NULL DEFAULT NULL,
  `sent_at` DATETIME NULL DEFAULT NULL,
  `dedupe_key` VARCHAR(120) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_institution_emails_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_institution_emails_dedupe_key` (`tenant_id`,`dedupe_key`),
  KEY `ix_institution_emails_status_next_attempt_at` (`status`,`next_attempt_at`),
  CONSTRAINT `fk_institution_emails_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Emails from the platform to an institution, with their result';

CREATE TABLE `subscription_plans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `currency` CHAR(3) NOT NULL,
  `monthly_price` DECIMAL(19,4) NULL DEFAULT NULL,
  `annual_price` DECIMAL(19,4) NULL DEFAULT NULL,
  `trial_days` INT UNSIGNED NOT NULL DEFAULT 0,
  `grace_days` INT UNSIGNED NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 0,
  `sort_order` INT UNSIGNED NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_subscription_plans_code` (`code`),
  CONSTRAINT `ck_subscription_plans_priced` CHECK (is_active = 0 OR (monthly_price IS NOT NULL AND annual_price IS NOT NULL)),
  CONSTRAINT `ck_subscription_plans_price` CHECK (COALESCE(monthly_price,0) >= 0 AND COALESCE(annual_price,0) >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Subscription plans and prices';

CREATE TABLE `plan_limits` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `plan_id` BIGINT UNSIGNED NOT NULL,
  `limit_key` VARCHAR(60) NOT NULL,
  `limit_type` ENUM('quantity','module') NOT NULL DEFAULT 'quantity',
  `limit_value` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_unlimited` TINYINT(1) NOT NULL DEFAULT 0,
  `is_enabled` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_plan_limits_plan_id_limit_key` (`plan_id`,`limit_key`),
  CONSTRAINT `fk_plan_limits_plan_id` FOREIGN KEY (`plan_id`) REFERENCES `subscription_plans` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_plan_limits_explicit` CHECK (limit_type = 'module' OR is_unlimited = 1 OR limit_value IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Limits and enabled modules per plan';

-- --------------------------------------------------------------------
-- TENANT CONFIGURATION AND IDENTITY
-- --------------------------------------------------------------------

CREATE TABLE `tenant_settings` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `currency_decimals` INT UNSIGNED NOT NULL DEFAULT 2,
  `timezone` VARCHAR(60) NOT NULL,
  `locale` VARCHAR(20) NOT NULL,
  `date_format` VARCHAR(20) NOT NULL,
  `business_date` DATE NOT NULL,
  `brand_primary` VARCHAR(7) NULL DEFAULT NULL,
  `brand_accent` VARCHAR(7) NULL DEFAULT NULL,
  `receipt_header` VARCHAR(255) NULL DEFAULT NULL,
  `receipt_footer` VARCHAR(255) NULL DEFAULT NULL,
  `sms_sender` VARCHAR(11) NULL DEFAULT NULL COMMENT 'Name shown on SMS; empty: made from the name of the institution',
  `allow_interbranch` TINYINT(1) NOT NULL DEFAULT 1,
  `allow_self_approval` TINYINT(1) NOT NULL DEFAULT 0,
  `self_approval_max` DECIMAL(19,4) NULL DEFAULT NULL,
  `require_kyc_approval` TINYINT(1) NOT NULL DEFAULT 1,
  `session_idle_minutes` INT UNSIGNED NOT NULL DEFAULT 30,
  `session_absolute_hours` INT UNSIGNED NOT NULL DEFAULT 12,
  `password_min_length` INT UNSIGNED NOT NULL DEFAULT 12,
  `password_expiry_days` INT UNSIGNED NOT NULL DEFAULT 0,
  `max_failed_logins` INT UNSIGNED NOT NULL DEFAULT 5,
  `lockout_minutes` INT UNSIGNED NOT NULL DEFAULT 15,
  `require_two_factor` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tenant_settings_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_tenant_settings_tenant_id` (`tenant_id`),
  CONSTRAINT `fk_tenant_settings_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_tenant_settings_decimals` CHECK (currency_decimals <= 4),
  CONSTRAINT `ck_tenant_settings_selfappr` CHECK (allow_self_approval = 0 OR self_approval_max IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Locale, branding and operating policy, one row per tenant';

CREATE TABLE `tenant_parameters` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `param_key` VARCHAR(80) NOT NULL,
  `param_value` TEXT NOT NULL,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `source_note` VARCHAR(255) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tenant_parameters_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_tenant_parameters_param_key_effective_from` (`tenant_id`,`param_key`,`effective_from`),
  CONSTRAINT `fk_tenant_parameters_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_tenant_parameters_dates` CHECK (effective_to IS NULL OR effective_to >= effective_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Versioned regulatory, tax, limit and policy parameters';

CREATE TABLE `branches` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(20) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `city` VARCHAR(80) NULL DEFAULT NULL,
  `region` VARCHAR(80) NULL DEFAULT NULL,
  `ghanapost_gps` VARCHAR(20) NULL DEFAULT NULL,
  `is_head_office` TINYINT(1) NOT NULL DEFAULT 0,
  `manager_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `opened_on` DATE NULL DEFAULT NULL,
  `settings` JSON NULL,
  `status` ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_branches_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_branches_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_branches_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Branches and operating settings';

CREATE TABLE `users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `home_branch_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `staff_number` VARCHAR(40) NULL DEFAULT NULL,
  `username` VARCHAR(80) NOT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `job_title` VARCHAR(100) NULL DEFAULT NULL,
  `date_of_birth` DATE NULL DEFAULT NULL,
  `password_hash` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('invited','active','suspended','locked','archived') NOT NULL DEFAULT 'invited',
  `must_change_password` TINYINT(1) NOT NULL DEFAULT 1,
  `failed_logins` INT UNSIGNED NOT NULL DEFAULT 0,
  `locked_until` DATETIME NULL DEFAULT NULL,
  `last_login_at` DATETIME NULL DEFAULT NULL,
  `password_changed_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_users_username` (`tenant_id`,`username`),
  UNIQUE KEY `uq_users_email` (`tenant_id`,`email`),
  UNIQUE KEY `uq_users_staff_number` (`tenant_id`,`staff_number`),
  KEY `ix_users_status` (`tenant_id`,`status`),
  CONSTRAINT `fk_users_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_users_home_branch_id` FOREIGN KEY (`tenant_id`,`home_branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_users_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_users_active_pw` CHECK (status <> 'active' OR password_hash IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant staff, collectors and agent logins';

CREATE TABLE `role_templates` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `default_scope` ENUM('branch','own','tenant') NOT NULL DEFAULT 'branch',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_role_templates_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='System role templates copied to each new tenant';

CREATE TABLE `role_template_permissions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `role_template_id` BIGINT UNSIGNED NOT NULL,
  `permission_id` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_role_template_permissions_role_template_id_permission_id` (`role_template_id`,`permission_id`),
  CONSTRAINT `fk_role_template_permissions_role_template_id` FOREIGN KEY (`role_template_id`) REFERENCES `role_templates` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_role_template_permissions_permission_id` FOREIGN KEY (`permission_id`) REFERENCES `permissions` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Permissions held by role templates';

CREATE TABLE `roles` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `is_system` TINYINT(1) NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_roles_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_roles_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_roles_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant roles';

CREATE TABLE `role_permissions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `role_id` BIGINT UNSIGNED NOT NULL,
  `permission_id` BIGINT UNSIGNED NOT NULL,
  `granted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_role_permissions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_role_permissions_role_id_permission_id` (`tenant_id`,`role_id`,`permission_id`),
  CONSTRAINT `fk_role_permissions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_role_permissions_role_id` FOREIGN KEY (`tenant_id`,`role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_role_permissions_permission_id` FOREIGN KEY (`permission_id`) REFERENCES `permissions` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_role_permissions_granted_by` FOREIGN KEY (`tenant_id`,`granted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Permissions held by tenant roles';

CREATE TABLE `user_roles` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `role_id` BIGINT UNSIGNED NOT NULL,
  `data_scope` ENUM('branch','own','tenant') NOT NULL DEFAULT 'branch',
  `valid_from` DATE NULL DEFAULT NULL,
  `valid_to` DATE NULL DEFAULT NULL,
  `assigned_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_roles_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_user_roles_user_id_role_id` (`tenant_id`,`user_id`,`role_id`),
  CONSTRAINT `fk_user_roles_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_user_roles_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_user_roles_role_id` FOREIGN KEY (`tenant_id`,`role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_user_roles_assigned_by` FOREIGN KEY (`tenant_id`,`assigned_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Role assignments and data scope';

CREATE TABLE `user_branches` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_branches_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_user_branches_user_id_branch_id` (`tenant_id`,`user_id`,`branch_id`),
  CONSTRAINT `fk_user_branches_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_user_branches_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_user_branches_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Branches each user may work in';

CREATE TABLE `subscriptions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `plan_id` BIGINT UNSIGNED NOT NULL,
  `billing_cycle` ENUM('monthly','annual') NOT NULL DEFAULT 'monthly',
  `price` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `currency` CHAR(3) NOT NULL,
  `status` ENUM('trial','active','grace','expired','cancelled','superseded') NOT NULL DEFAULT 'trial',
  `starts_on` DATE NOT NULL,
  `trial_ends_on` DATE NULL DEFAULT NULL,
  `current_period_end` DATE NOT NULL,
  `grace_ends_on` DATE NULL DEFAULT NULL,
  `auto_renew` TINYINT(1) NOT NULL DEFAULT 0,
  `cancelled_at` DATETIME NULL DEFAULT NULL,
  `current_tenant_id` BIGINT UNSIGNED GENERATED ALWAYS AS (CASE WHEN status IN ('trial','active','grace') THEN tenant_id ELSE NULL END) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_subscriptions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_subscriptions_current_tenant_id` (`current_tenant_id`),
  KEY `ix_subscriptions_status_current_period_end` (`status`,`current_period_end`),
  CONSTRAINT `fk_subscriptions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_subscriptions_plan_id` FOREIGN KEY (`plan_id`) REFERENCES `subscription_plans` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_subscriptions_price` CHECK (price >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant plan, trial, grace and renewal dates';

CREATE TABLE `subscription_invoices` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `subscription_id` BIGINT UNSIGNED NOT NULL,
  `invoice_number` VARCHAR(40) NOT NULL,
  `issue_date` DATE NOT NULL,
  `due_date` DATE NOT NULL,
  `period_start` DATE NOT NULL,
  `period_end` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `subtotal` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `tax_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `total_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `paid_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('draft','issued','part_paid','paid','overdue','void') NOT NULL DEFAULT 'draft',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_subscription_invoices_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_subscription_invoices_invoice_number` (`invoice_number`),
  KEY `ix_subscription_invoices_status_due_date` (`status`,`due_date`),
  CONSTRAINT `fk_subscription_invoices_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_subscription_invoices_subscription_id` FOREIGN KEY (`tenant_id`,`subscription_id`) REFERENCES `subscriptions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_subscription_invoices_total` CHECK (total_amount = subtotal + tax_amount AND paid_amount >= 0 AND paid_amount <= total_amount)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Platform invoices, separate from tenant ledgers';

CREATE TABLE `subscription_payments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `invoice_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(60) NOT NULL,
  `provider` VARCHAR(40) NOT NULL,
  `provider_reference` VARCHAR(120) NULL DEFAULT NULL,
  `method` VARCHAR(40) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `paid_at` DATETIME NOT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `notes` VARCHAR(255) NULL DEFAULT NULL,
  `recorded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_subscription_payments_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_subscription_payments_reference` (`reference`),
  UNIQUE KEY `uq_subscription_payments_provider_provider_reference` (`provider`,`provider_reference`),
  UNIQUE KEY `uq_subscription_payments_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  CONSTRAINT `fk_subscription_payments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_subscription_payments_invoice_id` FOREIGN KEY (`tenant_id`,`invoice_id`) REFERENCES `subscription_invoices` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_subscription_payments_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `subscription_payments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_subscription_payments_recorded_by` FOREIGN KEY (`recorded_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_subscription_payments_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Payments made to KUDIX by tenants';

CREATE TABLE `support_tickets` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `ticket_number` VARCHAR(40) NOT NULL,
  `subject` VARCHAR(190) NOT NULL,
  `category` VARCHAR(60) NOT NULL,
  `priority` ENUM('normal','low','high','urgent') NOT NULL DEFAULT 'normal',
  `status` ENUM('open','in_progress','waiting','resolved','closed') NOT NULL DEFAULT 'open',
  `created_by` BIGINT UNSIGNED NOT NULL,
  `assigned_to` BIGINT UNSIGNED NULL DEFAULT NULL,
  `resolved_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_support_tickets_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_support_tickets_ticket_number` (`ticket_number`),
  KEY `ix_support_tickets_status_priority` (`status`,`priority`),
  CONSTRAINT `fk_support_tickets_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_tickets_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_tickets_assigned_to` FOREIGN KEY (`assigned_to`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Support requests from tenants';

CREATE TABLE `support_ticket_messages` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `ticket_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `platform_admin_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_internal` TINYINT(1) NOT NULL DEFAULT 0,
  `body` TEXT NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_support_ticket_messages_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_support_ticket_messages_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_ticket_messages_ticket_id` FOREIGN KEY (`tenant_id`,`ticket_id`) REFERENCES `support_tickets` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_ticket_messages_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_ticket_messages_platform_admin_id` FOREIGN KEY (`platform_admin_id`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_support_ticket_messages_author` CHECK ((user_id IS NULL) <> (platform_admin_id IS NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Support conversation';

CREATE TABLE `support_access_grants` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `platform_admin_id` BIGINT UNSIGNED NOT NULL,
  `ticket_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reason` VARCHAR(500) NOT NULL,
  `access_scope` JSON NOT NULL,
  `status` ENUM('requested','approved','denied','revoked','expired') NOT NULL DEFAULT 'requested',
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `expires_at` DATETIME NULL DEFAULT NULL,
  `revoked_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_support_access_grants_tenant_row` (`tenant_id`,`id`),
  KEY `ix_support_access_grants_platform_admin_id_status` (`platform_admin_id`,`status`),
  CONSTRAINT `fk_support_access_grants_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_access_grants_platform_admin_id` FOREIGN KEY (`platform_admin_id`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_access_grants_ticket_id` FOREIGN KEY (`tenant_id`,`ticket_id`) REFERENCES `support_tickets` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_support_access_grants_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_support_access_grants_approved` CHECK (status <> 'approved' OR (approved_by IS NOT NULL AND expires_at IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Time-limited support access approved by the tenant';

CREATE TABLE `auth_sessions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `session_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `account_type` ENUM('tenant_user','platform_admin','customer') NOT NULL DEFAULT 'tenant_user',
  `account_id` BIGINT UNSIGNED NOT NULL,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `user_agent` VARCHAR(255) NULL DEFAULT NULL,
  `last_seen_at` DATETIME NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `revoked_at` DATETIME NULL DEFAULT NULL,
  `revoke_reason` VARCHAR(100) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_auth_sessions_session_hash` (`session_hash`),
  KEY `ix_auth_sessions_account_type_account_id` (`account_type`,`account_id`),
  KEY `ix_auth_sessions_expires_at` (`expires_at`),
  CONSTRAINT `fk_auth_sessions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_auth_sessions_tenant` CHECK (account_type = 'platform_admin' OR tenant_id IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Revocable server-side sessions for all portals';

CREATE TABLE `auth_tokens` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `token_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `purpose` ENUM('password_reset','invitation','email_verify') NOT NULL DEFAULT 'password_reset',
  `account_type` ENUM('tenant_user','platform_admin','customer') NOT NULL DEFAULT 'tenant_user',
  `account_id` BIGINT UNSIGNED NOT NULL,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `expires_at` DATETIME NOT NULL,
  `used_at` DATETIME NULL DEFAULT NULL,
  `requested_ip` VARCHAR(45) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_auth_tokens_token_hash` (`token_hash`),
  KEY `ix_auth_tokens_account_type_account_id_purpose` (`account_type`,`account_id`,`purpose`),
  CONSTRAINT `fk_auth_tokens_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Hashed, single-use invitation and reset tokens';

CREATE TABLE `auth_two_factor` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `account_type` ENUM('tenant_user','platform_admin','customer') NOT NULL DEFAULT 'tenant_user',
  `account_id` BIGINT UNSIGNED NOT NULL,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `secret_encrypted` TEXT NOT NULL,
  `recovery_hashes` JSON NULL,
  `last_used_step` BIGINT UNSIGNED NULL DEFAULT NULL,
  `enabled_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_auth_two_factor_account_type_account_id` (`account_type`,`account_id`),
  CONSTRAINT `fk_auth_two_factor_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Encrypted two-factor secrets and hashed recovery codes';

CREATE TABLE `login_attempts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `account_type` ENUM('tenant_user','platform_admin','customer') NOT NULL DEFAULT 'tenant_user',
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `identifier_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `user_agent` VARCHAR(255) NULL DEFAULT NULL,
  `succeeded` TINYINT(1) NOT NULL DEFAULT 0,
  `failure_reason` VARCHAR(60) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `ix_login_attempts_identifier_hash_created_at` (`identifier_hash`,`created_at`),
  KEY `ix_login_attempts_ip_address_created_at` (`ip_address`,`created_at`),
  KEY `ix_login_attempts_tenant_id_created_at` (`tenant_id`,`created_at`),
  CONSTRAINT `fk_login_attempts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Login history and rate limiting';

CREATE TABLE `approval_policies` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `action_code` VARCHAR(80) NOT NULL,
  `branch_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `min_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `max_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `required_levels` INT UNSIGNED NOT NULL DEFAULT 1,
  `level1_role_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `level2_role_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `level3_role_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_approval_policies_tenant_row` (`tenant_id`,`id`),
  KEY `ix_approval_policies_action_code_is_active` (`tenant_id`,`action_code`,`is_active`),
  CONSTRAINT `fk_approval_policies_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_policies_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_policies_level1_role_id` FOREIGN KEY (`tenant_id`,`level1_role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_policies_level2_role_id` FOREIGN KEY (`tenant_id`,`level2_role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_policies_level3_role_id` FOREIGN KEY (`tenant_id`,`level3_role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_approval_policies_levels` CHECK (required_levels BETWEEN 1 AND 3),
  CONSTRAINT `ck_approval_policies_range` CHECK (max_amount IS NULL OR max_amount >= min_amount)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Approval rules by action, amount and branch';

CREATE TABLE `approval_requests` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `request_number` VARCHAR(40) NOT NULL,
  `action_code` VARCHAR(80) NOT NULL,
  `subject_type` VARCHAR(60) NOT NULL,
  `subject_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `summary` VARCHAR(255) NOT NULL,
  `payload` JSON NULL,
  `required_levels` INT UNSIGNED NOT NULL DEFAULT 1,
  `current_level` INT UNSIGNED NOT NULL DEFAULT 1,
  `status` ENUM('pending','approved','rejected','cancelled','expired','executed') NOT NULL DEFAULT 'pending',
  `requested_by` BIGINT UNSIGNED NOT NULL,
  `expires_at` DATETIME NULL DEFAULT NULL,
  `executed_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_approval_requests_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_approval_requests_request_number` (`tenant_id`,`request_number`),
  KEY `ix_approval_requests_status_action_code` (`tenant_id`,`status`,`action_code`),
  KEY `ix_approval_requests_subject_type_subject_id` (`tenant_id`,`subject_type`,`subject_id`),
  CONSTRAINT `fk_approval_requests_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_requests_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_requests_requested_by` FOREIGN KEY (`tenant_id`,`requested_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Maker-checker requests';

CREATE TABLE `approval_decisions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `request_id` BIGINT UNSIGNED NOT NULL,
  `level_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `decision` ENUM('approved','rejected') NOT NULL,
  `decided_by` BIGINT UNSIGNED NOT NULL,
  `is_self_exception` TINYINT(1) NOT NULL DEFAULT 0,
  `comment` VARCHAR(500) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_approval_decisions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_approval_decisions_request_id_level_no` (`tenant_id`,`request_id`,`level_no`),
  UNIQUE KEY `uq_approval_decisions_request_id_decided_by` (`tenant_id`,`request_id`,`decided_by`),
  CONSTRAINT `fk_approval_decisions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_decisions_request_id` FOREIGN KEY (`tenant_id`,`request_id`) REFERENCES `approval_requests` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_approval_decisions_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Decision at each approval level';

CREATE TABLE `idempotency_keys` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `action_code` VARCHAR(80) NOT NULL,
  `idem_key` VARCHAR(100) NOT NULL,
  `request_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `actor_type` VARCHAR(30) NOT NULL,
  `actor_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `status` ENUM('processing','completed','failed') NOT NULL DEFAULT 'processing',
  `result_reference` VARCHAR(4000) NULL DEFAULT NULL,
  `response` JSON NULL,
  `completed_at` DATETIME NULL DEFAULT NULL,
  `expires_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_idempotency_keys_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_idempotency_keys_action_code_idem_key` (`tenant_id`,`action_code`,`idem_key`),
  CONSTRAINT `fk_idempotency_keys_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Prevents duplicate financial actions';

CREATE TABLE `number_sequences` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `sequence_key` VARCHAR(80) NOT NULL,
  `prefix` VARCHAR(20) NULL DEFAULT NULL,
  `pad_length` INT UNSIGNED NOT NULL DEFAULT 6,
  `next_value` BIGINT UNSIGNED NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_number_sequences_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_number_sequences_sequence_key` (`tenant_id`,`sequence_key`),
  CONSTRAINT `fk_number_sequences_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Counters for customer, account, loan and receipt numbers';

CREATE TABLE `audit_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `branch_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `actor_type` ENUM('tenant_user','platform_admin','customer','system','provider') NOT NULL DEFAULT 'tenant_user',
  `actor_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `actor_name` VARCHAR(150) NULL DEFAULT NULL,
  `action` VARCHAR(100) NOT NULL,
  `target_type` VARCHAR(60) NULL DEFAULT NULL,
  `target_id` VARCHAR(60) NULL DEFAULT NULL,
  `result` ENUM('success','denied','failed') NOT NULL DEFAULT 'success',
  `reason` VARCHAR(500) NULL DEFAULT NULL,
  `before_data` JSON NULL,
  `after_data` JSON NULL,
  `ip_address` VARCHAR(45) NULL DEFAULT NULL,
  `user_agent` VARCHAR(255) NULL DEFAULT NULL,
  `request_id` VARCHAR(40) NULL DEFAULT NULL,
  `support_grant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `ix_audit_logs_tenant_id_created_at` (`tenant_id`,`created_at`),
  KEY `ix_audit_logs_tenant_id_target_type_target_id` (`tenant_id`,`target_type`,`target_id`),
  KEY `ix_audit_logs_tenant_id_actor_type_actor_id` (`tenant_id`,`actor_type`,`actor_id`),
  KEY `ix_audit_logs_action_created_at` (`action`,`created_at`),
  CONSTRAINT `fk_audit_logs_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_audit_logs_support_grant_id` FOREIGN KEY (`support_grant_id`) REFERENCES `support_access_grants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Append-only audit events';

CREATE TABLE `job_runs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `job_name` VARCHAR(80) NOT NULL,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_date` DATE NULL DEFAULT NULL,
  `status` ENUM('running','succeeded','failed') NOT NULL DEFAULT 'running',
  `started_at` DATETIME NOT NULL,
  `finished_at` DATETIME NULL DEFAULT NULL,
  `records_processed` INT UNSIGNED NOT NULL DEFAULT 0,
  `message` TEXT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `ix_job_runs_job_name_business_date` (`job_name`,`business_date`),
  KEY `ix_job_runs_tenant_id_status` (`tenant_id`,`status`),
  CONSTRAINT `fk_job_runs_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Scheduled task history';

-- --------------------------------------------------------------------
-- CUSTOMERS AND KYC
-- --------------------------------------------------------------------

CREATE TABLE `areas` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `cashier_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `agent_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_areas_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_areas_name` (`tenant_id`,`name`),
  CONSTRAINT `fk_areas_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_areas_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_areas_cashier_user_id` FOREIGN KEY (`tenant_id`,`cashier_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_areas_agent_user_id` FOREIGN KEY (`tenant_id`,`agent_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Areas where the institution works, each with its officer and agent';

CREATE TABLE `customers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `customer_number` VARCHAR(40) NOT NULL,
  `loan_account_number` VARCHAR(40) NULL DEFAULT NULL,
  `customer_type` ENUM('individual','joint','group','corporate') NOT NULL DEFAULT 'individual',
  `display_name` VARCHAR(190) NOT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `alt_phone` VARCHAR(20) NULL DEFAULT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `classification` VARCHAR(60) NULL DEFAULT NULL,
  `risk_rating` ENUM('unrated','low','medium','high') NOT NULL DEFAULT 'unrated',
  `status` ENUM('pending','active','inactive','suspended','closed') NOT NULL DEFAULT 'pending',
  `kyc_status` ENUM('incomplete','submitted','approved','rejected','expired') NOT NULL DEFAULT 'incomplete',
  `photo_path` VARCHAR(255) NULL DEFAULT NULL,
  `area_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `assigned_officer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `joined_on` DATE NOT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customers_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customers_customer_number` (`tenant_id`,`customer_number`),
  UNIQUE KEY `uq_customers_loan_account_number` (`tenant_id`,`loan_account_number`),
  KEY `ix_customers_display_name` (`tenant_id`,`display_name`),
  KEY `ix_customers_phone` (`tenant_id`,`phone`),
  KEY `ix_customers_branch_id_status` (`tenant_id`,`branch_id`,`status`),
  KEY `ix_customers_kyc_status` (`tenant_id`,`kyc_status`),
  CONSTRAINT `fk_customers_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customers_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customers_area_id` FOREIGN KEY (`tenant_id`,`area_id`) REFERENCES `areas` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customers_assigned_officer_id` FOREIGN KEY (`tenant_id`,`assigned_officer_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customers_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Common details for every customer type';

CREATE TABLE `customer_individuals` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `title` VARCHAR(20) NULL DEFAULT NULL,
  `first_name` VARCHAR(80) NOT NULL,
  `middle_name` VARCHAR(80) NULL DEFAULT NULL,
  `last_name` VARCHAR(80) NOT NULL,
  `gender` VARCHAR(20) NULL DEFAULT NULL,
  `date_of_birth` DATE NULL DEFAULT NULL,
  `marital_status` VARCHAR(30) NULL DEFAULT NULL,
  `nationality` VARCHAR(60) NULL DEFAULT NULL,
  `id_type` VARCHAR(40) NULL DEFAULT NULL,
  `id_number` VARCHAR(60) NULL DEFAULT NULL,
  `id_issued_on` DATE NULL DEFAULT NULL,
  `id_expires_on` DATE NULL DEFAULT NULL,
  `occupation` VARCHAR(100) NULL DEFAULT NULL,
  `employer` VARCHAR(150) NULL DEFAULT NULL,
  `monthly_income` DECIMAL(19,4) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_individuals_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customer_individuals_customer_id` (`tenant_id`,`customer_id`),
  UNIQUE KEY `uq_customer_individuals_id_type_id_number` (`tenant_id`,`id_type`,`id_number`),
  KEY `ix_customer_individuals_last_name_first_name_date_of_birth` (`tenant_id`,`last_name`,`first_name`,`date_of_birth`),
  CONSTRAINT `fk_customer_individuals_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_individuals_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Personal, identification and employment details';

CREATE TABLE `customer_corporates` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `registered_name` VARCHAR(190) NOT NULL,
  `registration_number` VARCHAR(60) NULL DEFAULT NULL,
  `tax_number` VARCHAR(60) NULL DEFAULT NULL,
  `business_type` VARCHAR(80) NULL DEFAULT NULL,
  `industry` VARCHAR(80) NULL DEFAULT NULL,
  `registered_on` DATE NULL DEFAULT NULL,
  `contact_person` VARCHAR(150) NULL DEFAULT NULL,
  `contact_phone` VARCHAR(20) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_corporates_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customer_corporates_customer_id` (`tenant_id`,`customer_id`),
  UNIQUE KEY `uq_customer_corporates_registration_number` (`tenant_id`,`registration_number`),
  CONSTRAINT `fk_customer_corporates_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_corporates_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Registration details of organisations';

CREATE TABLE `customer_addresses` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `address_type` ENUM('residential','business','postal') NOT NULL DEFAULT 'residential',
  `line1` VARCHAR(255) NOT NULL,
  `landmark` VARCHAR(255) NULL DEFAULT NULL,
  `city` VARCHAR(80) NULL DEFAULT NULL,
  `district` VARCHAR(80) NULL DEFAULT NULL,
  `region` VARCHAR(80) NULL DEFAULT NULL,
  `ghanapost_gps` VARCHAR(20) NULL DEFAULT NULL,
  `is_primary` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_addresses_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_customer_addresses_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_addresses_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Customer addresses';

CREATE TABLE `customer_contacts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `contact_type` ENUM('next_of_kin','emergency','reference') NOT NULL DEFAULT 'next_of_kin',
  `full_name` VARCHAR(150) NOT NULL,
  `relationship` VARCHAR(60) NULL DEFAULT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `alt_phone` VARCHAR(20) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_contacts_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_customer_contacts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_contacts_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Next of kin and emergency contacts';

CREATE TABLE `customer_members` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `member_customer_id` BIGINT UNSIGNED NOT NULL,
  `member_role` VARCHAR(60) NULL DEFAULT NULL,
  `is_signatory` TINYINT(1) NOT NULL DEFAULT 0,
  `joined_on` DATE NOT NULL,
  `left_on` DATE NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_members_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customer_members_customer_id_member_customer_id` (`tenant_id`,`customer_id`,`member_customer_id`),
  CONSTRAINT `fk_customer_members_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_members_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_members_member_customer_id` FOREIGN KEY (`tenant_id`,`member_customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_customer_members_self` CHECK (customer_id <> member_customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Members of joint and group customers';

CREATE TABLE `customer_documents` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `document_type` VARCHAR(60) NOT NULL,
  `document_number` VARCHAR(80) NULL DEFAULT NULL,
  `storage_path` VARCHAR(255) NOT NULL,
  `original_name` VARCHAR(255) NOT NULL,
  `mime_type` VARCHAR(100) NOT NULL,
  `size_bytes` BIGINT UNSIGNED NOT NULL,
  `sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `expires_on` DATE NULL DEFAULT NULL,
  `status` ENUM('pending','approved','rejected','expired','archived') NOT NULL DEFAULT 'pending',
  `uploaded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reviewed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reviewed_at` DATETIME NULL DEFAULT NULL,
  `review_note` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_documents_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customer_documents_storage_path` (`storage_path`),
  KEY `ix_customer_documents_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  CONSTRAINT `fk_customer_documents_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_documents_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_documents_uploaded_by` FOREIGN KEY (`tenant_id`,`uploaded_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_documents_reviewed_by` FOREIGN KEY (`tenant_id`,`reviewed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='KYC files and review status';

CREATE TABLE `customer_kyc_reviews` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `decision` ENUM('submitted','approved','rejected','returned') NOT NULL,
  `risk_rating` VARCHAR(20) NULL DEFAULT NULL,
  `comment` VARCHAR(500) NULL DEFAULT NULL,
  `reviewed_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_kyc_reviews_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_customer_kyc_reviews_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_kyc_reviews_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_kyc_reviews_reviewed_by` FOREIGN KEY (`tenant_id`,`reviewed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='KYC decisions';

CREATE TABLE `customer_guarantors` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `alt_phone` VARCHAR(20) NULL DEFAULT NULL,
  `id_type` VARCHAR(40) NULL DEFAULT NULL,
  `id_number` VARCHAR(60) NULL DEFAULT NULL,
  `relationship` VARCHAR(60) NULL DEFAULT NULL,
  `occupation` VARCHAR(100) NULL DEFAULT NULL,
  `workplace` VARCHAR(150) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `photo_path` VARCHAR(255) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_guarantors_tenant_row` (`tenant_id`,`id`),
  KEY `ix_customer_guarantors_customer_id` (`tenant_id`,`customer_id`),
  CONSTRAINT `fk_customer_guarantors_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_guarantors_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_guarantors_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='People who stand for a customer, recorded at registration';

CREATE TABLE `customer_consents` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `consent_type` VARCHAR(60) NOT NULL,
  `granted` TINYINT(1) NOT NULL DEFAULT 0,
  `channel` VARCHAR(40) NOT NULL,
  `policy_version` VARCHAR(40) NULL DEFAULT NULL,
  `recorded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_consents_tenant_row` (`tenant_id`,`id`),
  KEY `ix_customer_consents_customer_id_consent_type` (`tenant_id`,`customer_id`,`consent_type`),
  CONSTRAINT `fk_customer_consents_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_consents_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_consents_recorded_by` FOREIGN KEY (`tenant_id`,`recorded_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Privacy and messaging consent history';

CREATE TABLE `customer_notes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `note` TEXT NOT NULL,
  `is_sensitive` TINYINT(1) NOT NULL DEFAULT 0,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_notes_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_customer_notes_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_notes_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_notes_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Staff notes';

CREATE TABLE `customer_portal_users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `username` VARCHAR(80) NOT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `password_hash` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('invited','active','suspended','locked','archived') NOT NULL DEFAULT 'invited',
  `failed_logins` INT UNSIGNED NOT NULL DEFAULT 0,
  `locked_until` DATETIME NULL DEFAULT NULL,
  `last_login_at` DATETIME NULL DEFAULT NULL,
  `pin_hash` VARCHAR(255) NULL DEFAULT NULL,
  `pin_failed` INT UNSIGNED NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_portal_users_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_customer_portal_users_username` (`tenant_id`,`username`),
  UNIQUE KEY `uq_customer_portal_users_customer_id` (`tenant_id`,`customer_id`),
  CONSTRAINT `fk_customer_portal_users_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_portal_users_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_customer_portal_users_active_pw` CHECK (status <> 'active' OR password_hash IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Customer portal logins';

-- --------------------------------------------------------------------
-- GENERAL LEDGER
-- --------------------------------------------------------------------

CREATE TABLE `gl_account_templates` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(20) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `account_type` ENUM('asset','liability','equity','income','expense') NOT NULL,
  `normal_side` ENUM('debit','credit') NOT NULL,
  `parent_code` VARCHAR(20) NULL DEFAULT NULL,
  `is_header` TINYINT(1) NOT NULL DEFAULT 0,
  `is_control` TINYINT(1) NOT NULL DEFAULT 0,
  `cash_flow_category` ENUM('none','operating','investing','financing','cash') NOT NULL DEFAULT 'none',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_gl_account_templates_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Editable starter chart of accounts copied to new tenants';

CREATE TABLE `gl_mapping_keys` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mapping_key` VARCHAR(80) NOT NULL,
  `description` VARCHAR(255) NOT NULL,
  `expected_type` ENUM('asset','liability','equity','income','expense') NOT NULL,
  `default_template_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_gl_mapping_keys_mapping_key` (`mapping_key`),
  CONSTRAINT `fk_gl_mapping_keys_default_template_id` FOREIGN KEY (`default_template_id`) REFERENCES `gl_account_templates` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Catalogue of accounting mapping keys';

CREATE TABLE `gl_accounts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(20) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `account_type` ENUM('asset','liability','equity','income','expense') NOT NULL,
  `normal_side` ENUM('debit','credit') NOT NULL,
  `parent_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_header` TINYINT(1) NOT NULL DEFAULT 0,
  `is_control` TINYINT(1) NOT NULL DEFAULT 0,
  `cash_flow_category` ENUM('none','operating','investing','financing','cash') NOT NULL DEFAULT 'none',
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_gl_accounts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_gl_accounts_code` (`tenant_id`,`code`),
  KEY `ix_gl_accounts_account_type` (`tenant_id`,`account_type`),
  CONSTRAINT `fk_gl_accounts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_accounts_parent_id` FOREIGN KEY (`tenant_id`,`parent_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant chart of accounts';

CREATE TABLE `financial_periods` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(60) NOT NULL,
  `start_date` DATE NOT NULL,
  `end_date` DATE NOT NULL,
  `status` ENUM('open','closing','closed') NOT NULL DEFAULT 'open',
  `closed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_financial_periods_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_financial_periods_start_date` (`tenant_id`,`start_date`),
  CONSTRAINT `fk_financial_periods_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_financial_periods_closed_by` FOREIGN KEY (`tenant_id`,`closed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_financial_periods_dates` CHECK (end_date >= start_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Accounting periods';

CREATE TABLE `journal_entries` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `entry_date` DATE NOT NULL,
  `period_id` BIGINT UNSIGNED NOT NULL,
  `entry_type` ENUM('automatic','manual','adjustment','reversal','opening','closing') NOT NULL DEFAULT 'automatic',
  `source_type` VARCHAR(60) NOT NULL,
  `source_reference` VARCHAR(80) NULL DEFAULT NULL,
  `description` VARCHAR(255) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `status` ENUM('draft','pending_approval','posted','cancelled') NOT NULL DEFAULT 'draft',
  `total_debit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `total_credit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_journal_entries_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_journal_entries_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_journal_entries_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_journal_entries_entry_date_status` (`tenant_id`,`entry_date`,`status`),
  KEY `ix_journal_entries_source_type_source_reference` (`tenant_id`,`source_type`,`source_reference`),
  CONSTRAINT `fk_journal_entries_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_period_id` FOREIGN KEY (`tenant_id`,`period_id`) REFERENCES `financial_periods` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_entries_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_journal_entries_reversal` CHECK (reversal_of_id IS NULL OR (reversal_reason IS NOT NULL AND entry_type = 'reversal'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Journal headers; locked by trigger once posted';

CREATE TABLE `journal_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `journal_entry_id` BIGINT UNSIGNED NOT NULL,
  `line_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `debit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `credit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `subledger_type` VARCHAR(40) NULL DEFAULT NULL,
  `subledger_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `narration` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_journal_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_journal_lines_journal_entry_id_line_no` (`tenant_id`,`journal_entry_id`,`line_no`),
  KEY `ix_journal_lines_gl_account_id_branch_id` (`tenant_id`,`gl_account_id`,`branch_id`),
  KEY `ix_journal_lines_subledger_type_subledger_id` (`tenant_id`,`subledger_type`,`subledger_id`),
  CONSTRAINT `fk_journal_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_lines_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_lines_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_lines_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_journal_lines_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_journal_lines_one_side` CHECK ((debit > 0 AND credit = 0) OR (credit > 0 AND debit = 0))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Debit and credit lines; branch may differ from the header for inter-branch entries';

-- --------------------------------------------------------------------
-- PRODUCTS
-- --------------------------------------------------------------------

CREATE TABLE `savings_products` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `category` ENUM('ordinary','daily','weekly','monthly','group','children','target','special','susu_linked') NOT NULL DEFAULT 'ordinary',
  `is_guarantee_fund` TINYINT(1) NOT NULL DEFAULT 0,
  `currency` CHAR(3) NOT NULL,
  `min_opening_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `min_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `min_deposit` DECIMAL(19,4) NULL DEFAULT NULL,
  `max_deposit` DECIMAL(19,4) NULL DEFAULT NULL,
  `min_withdrawal` DECIMAL(19,4) NULL DEFAULT NULL,
  `max_withdrawal` DECIMAL(19,4) NULL DEFAULT NULL,
  `daily_withdrawal_limit` DECIMAL(19,4) NULL DEFAULT NULL,
  `overdraft_allowed` TINYINT(1) NOT NULL DEFAULT 0,
  `interest_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `interest_method` ENUM('none','daily_balance','minimum_balance','average_balance') NOT NULL DEFAULT 'none',
  `day_count` INT UNSIGNED NOT NULL DEFAULT 365,
  `interest_frequency` ENUM('monthly','quarterly','semiannual','annual','none') NOT NULL DEFAULT 'monthly',
  `dormancy_days` INT UNSIGNED NULL DEFAULT NULL,
  `closure_rules` JSON NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_products_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_products_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_savings_products_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_savings_products_rate` CHECK (interest_rate >= 0),
  CONSTRAINT `ck_savings_products_days` CHECK (day_count IN (360,365,366))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Savings product rules';

CREATE TABLE `susu_products` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `frequency` ENUM('daily','weekly','monthly') NOT NULL DEFAULT 'daily',
  `cycle_contributions` INT UNSIGNED NOT NULL DEFAULT 31,
  `min_contribution` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `commission_method` ENUM('one_contribution','percentage','fixed') NOT NULL DEFAULT 'one_contribution',
  `commission_rate` DECIMAL(9,6) NULL DEFAULT NULL,
  `commission_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `commission_timing` ENUM('cycle_end','first_contribution') NOT NULL DEFAULT 'cycle_end',
  `early_payout_allowed` TINYINT(1) NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_susu_products_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_susu_products_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_susu_products_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_susu_products_cycle` CHECK (cycle_contributions > 0),
  CONSTRAINT `ck_susu_products_comm` CHECK ((commission_method = 'one_contribution') OR (commission_method = 'percentage' AND commission_rate IS NOT NULL) OR (commission_method = 'fixed' AND commission_amount IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Susu cycle and commission rules';

CREATE TABLE `loan_products` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `loan_type` ENUM('individual','group','corporate','other') NOT NULL DEFAULT 'individual',
  `currency` CHAR(3) NOT NULL,
  `min_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `max_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `min_term` INT UNSIGNED NOT NULL DEFAULT 1,
  `max_term` INT UNSIGNED NOT NULL DEFAULT 1,
  `repayment_frequency` ENUM('monthly','daily','weekly','biweekly','quarterly','bullet') NOT NULL DEFAULT 'monthly',
  `interest_method` ENUM('flat','reducing_equal_instalment','reducing_equal_principal') NOT NULL DEFAULT 'flat',
  `interest_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `rate_period` ENUM('month','year','week','day') NOT NULL DEFAULT 'month',
  `day_count` INT UNSIGNED NOT NULL DEFAULT 365,
  `grace_type` ENUM('none','principal','principal_and_interest') NOT NULL DEFAULT 'none',
  `grace_instalments` INT UNSIGNED NOT NULL DEFAULT 0,
  `non_working_day_rule` ENUM('none','next_day','previous_day') NOT NULL DEFAULT 'none',
  `income_recognition` ENUM('accrual','cash') NOT NULL DEFAULT 'accrual',
  `suspend_accrual_days` INT UNSIGNED NULL DEFAULT NULL,
  `allocation_strategy` ENUM('oldest_instalment','component') NOT NULL DEFAULT 'oldest_instalment',
  `allocation_order` VARCHAR(100) NOT NULL,
  `penalty_method` ENUM('none','percent_overdue','fixed') NOT NULL DEFAULT 'none',
  `penalty_rate` DECIMAL(9,6) NULL DEFAULT NULL,
  `penalty_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `penalty_grace_days` INT UNSIGNED NOT NULL DEFAULT 0,
  `penalty_cap_percent` DECIMAL(9,6) NULL DEFAULT NULL,
  `early_settlement_rule` ENUM('interest_to_date','full_interest','rebate') NOT NULL DEFAULT 'interest_to_date',
  `rebate_percent` DECIMAL(9,6) NULL DEFAULT NULL,
  `gf_percent` DECIMAL(9,6) NULL DEFAULT NULL,
  `min_guarantors` INT UNSIGNED NOT NULL DEFAULT 0,
  `collateral_required` TINYINT(1) NOT NULL DEFAULT 0,
  `eligibility_rules` JSON NULL,
  `insurance_rules` JSON NULL,
  `allow_refinance` TINYINT(1) NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_products_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_products_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_loan_products_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_products_amount` CHECK (min_amount > 0 AND max_amount >= min_amount),
  CONSTRAINT `ck_loan_products_term` CHECK (min_term > 0 AND max_term >= min_term),
  CONSTRAINT `ck_loan_products_rate` CHECK (interest_rate >= 0),
  CONSTRAINT `ck_loan_products_gf` CHECK (gf_percent IS NULL OR (gf_percent >= 0 AND gf_percent <= 100)),
  CONSTRAINT `ck_loan_products_days` CHECK (day_count IN (360,365,366))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan calculation, penalty and allocation rules';

CREATE TABLE `loan_product_stages` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_id` BIGINT UNSIGNED NOT NULL,
  `stage_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `stage_code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `role_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `max_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `is_required` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_product_stages_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_product_stages_loan_product_id_stage_no` (`tenant_id`,`loan_product_id`,`stage_no`),
  CONSTRAINT `fk_loan_product_stages_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_product_stages_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_product_stages_role_id` FOREIGN KEY (`tenant_id`,`role_id`) REFERENCES `roles` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Approval stages and limits per loan product';

CREATE TABLE `fixed_deposit_products` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `min_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `max_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `min_term_days` INT UNSIGNED NOT NULL DEFAULT 1,
  `max_term_days` INT UNSIGNED NOT NULL DEFAULT 1,
  `interest_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `interest_method` ENUM('simple','compound') NOT NULL DEFAULT 'simple',
  `compounding_frequency` ENUM('none','monthly','quarterly','semiannual','annual') NOT NULL DEFAULT 'none',
  `day_count` INT UNSIGNED NOT NULL DEFAULT 365,
  `early_withdrawal_allowed` TINYINT(1) NOT NULL DEFAULT 0,
  `early_withdrawal_rate` DECIMAL(9,6) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fixed_deposit_products_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fixed_deposit_products_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_fixed_deposit_products_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fixed_deposit_products_term` CHECK (min_term_days > 0 AND max_term_days >= min_term_days),
  CONSTRAINT `ck_fixed_deposit_products_days` CHECK (day_count IN (360,365,366))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Term, rate and early-withdrawal rules';

CREATE TABLE `product_branches` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `savings_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `susu_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `fixed_deposit_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_product_branches_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_product_branches_branch_id_savings_product_id` (`tenant_id`,`branch_id`,`savings_product_id`),
  UNIQUE KEY `uq_product_branches_branch_id_susu_product_id` (`tenant_id`,`branch_id`,`susu_product_id`),
  UNIQUE KEY `uq_product_branches_branch_id_loan_product_id` (`tenant_id`,`branch_id`,`loan_product_id`),
  UNIQUE KEY `uq_product_branches_branch_id_fixed_deposit_product_id` (`tenant_id`,`branch_id`,`fixed_deposit_product_id`),
  CONSTRAINT `fk_product_branches_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_product_branches_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_product_branches_savings_product_id` FOREIGN KEY (`tenant_id`,`savings_product_id`) REFERENCES `savings_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_product_branches_susu_product_id` FOREIGN KEY (`tenant_id`,`susu_product_id`) REFERENCES `susu_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_product_branches_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_product_branches_fixed_deposit_product_id` FOREIGN KEY (`tenant_id`,`fixed_deposit_product_id`) REFERENCES `fixed_deposit_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_product_branches_one_product` CHECK ((savings_product_id IS NOT NULL) + (susu_product_id IS NOT NULL) + (loan_product_id IS NOT NULL) + (fixed_deposit_product_id IS NOT NULL) = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Branches where a product is offered';

CREATE TABLE `fee_definitions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `savings_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `susu_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `fixed_deposit_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `event_code` VARCHAR(60) NOT NULL,
  `calculation` ENUM('fixed','percentage','tiered') NOT NULL DEFAULT 'fixed',
  `amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `rate` DECIMAL(9,6) NULL DEFAULT NULL,
  `min_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `max_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `tiers` JSON NULL,
  `collection` ENUM('immediate','before_application','deduct_at_disbursement','upfront','spread_over_instalments') NOT NULL DEFAULT 'immediate',
  `income_gl_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fee_definitions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fee_definitions_code_effective_from` (`tenant_id`,`code`,`effective_from`),
  CONSTRAINT `fk_fee_definitions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fee_definitions_savings_product_id` FOREIGN KEY (`tenant_id`,`savings_product_id`) REFERENCES `savings_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fee_definitions_susu_product_id` FOREIGN KEY (`tenant_id`,`susu_product_id`) REFERENCES `susu_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fee_definitions_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fee_definitions_fixed_deposit_product_id` FOREIGN KEY (`tenant_id`,`fixed_deposit_product_id`) REFERENCES `fixed_deposit_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fee_definitions_income_gl_account_id` FOREIGN KEY (`tenant_id`,`income_gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fee_definitions_value` CHECK ((calculation = 'fixed' AND amount IS NOT NULL) OR (calculation = 'percentage' AND rate IS NOT NULL) OR (calculation = 'tiered' AND tiers IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Fees with effective dates';

CREATE TABLE `gl_mappings` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `mapping_key_id` BIGINT UNSIGNED NOT NULL,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `savings_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `susu_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `fixed_deposit_product_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `branch_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `product_scope` VARCHAR(100) GENERATED ALWAYS AS (CONCAT(COALESCE(savings_product_id,0),'-',COALESCE(susu_product_id,0),'-',COALESCE(loan_product_id,0),'-',COALESCE(fixed_deposit_product_id,0),'-',COALESCE(branch_id,0))) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_gl_mappings_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_gl_mappings_mapping_key_id_product_scope_effective_from` (`tenant_id`,`mapping_key_id`,`product_scope`,`effective_from`),
  CONSTRAINT `fk_gl_mappings_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_mapping_key_id` FOREIGN KEY (`mapping_key_id`) REFERENCES `gl_mapping_keys` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_savings_product_id` FOREIGN KEY (`tenant_id`,`savings_product_id`) REFERENCES `savings_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_susu_product_id` FOREIGN KEY (`tenant_id`,`susu_product_id`) REFERENCES `susu_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_fixed_deposit_product_id` FOREIGN KEY (`tenant_id`,`fixed_deposit_product_id`) REFERENCES `fixed_deposit_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_gl_mappings_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_gl_mappings_one_product` CHECK ((savings_product_id IS NOT NULL) + (susu_product_id IS NOT NULL) + (loan_product_id IS NOT NULL) + (fixed_deposit_product_id IS NOT NULL) <= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Ledger account for each event, optionally by product and branch';

-- --------------------------------------------------------------------
-- CASH AND TELLERS
-- --------------------------------------------------------------------

CREATE TABLE `cash_accounts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `cash_type` ENUM('till','vault','collector','petty_cash') NOT NULL DEFAULT 'till',
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `custodian_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `deputy_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `currency` CHAR(3) NOT NULL,
  `balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `max_balance` DECIMAL(19,4) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_accounts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_accounts_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_cash_accounts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_accounts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_accounts_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_accounts_custodian_user_id` FOREIGN KEY (`tenant_id`,`custodian_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_accounts_deputy_user_id` FOREIGN KEY (`tenant_id`,`deputy_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_accounts_balance` CHECK (balance >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Vaults, tills and collector cash';

CREATE TABLE `tellers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_code` VARCHAR(30) NOT NULL,
  `deposit_limit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `withdrawal_limit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tellers_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_tellers_teller_code` (`tenant_id`,`teller_code`),
  UNIQUE KEY `uq_tellers_user_id` (`tenant_id`,`user_id`),
  UNIQUE KEY `uq_tellers_cash_account_id` (`tenant_id`,`cash_account_id`),
  CONSTRAINT `fk_tellers_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tellers_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tellers_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tellers_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Teller profiles and limits';

CREATE TABLE `teller_sessions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `teller_id` BIGINT UNSIGNED NOT NULL,
  `session_number` VARCHAR(40) NOT NULL,
  `business_date` DATE NOT NULL,
  `opening_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `total_in` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `total_out` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `expected_closing` DECIMAL(19,4) NULL DEFAULT NULL,
  `counted_closing` DECIMAL(19,4) NULL DEFAULT NULL,
  `difference` DECIMAL(19,4) NULL DEFAULT NULL,
  `status` ENUM('open','pending_close','closed') NOT NULL DEFAULT 'open',
  `opened_at` DATETIME NOT NULL,
  `opened_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_at` DATETIME NULL DEFAULT NULL,
  `closed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `active_teller_id` BIGINT UNSIGNED GENERATED ALWAYS AS (CASE WHEN status IN ('open','pending_close') THEN teller_id ELSE NULL END) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_teller_sessions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_teller_sessions_session_number` (`tenant_id`,`session_number`),
  UNIQUE KEY `uq_teller_sessions_active_teller_id` (`tenant_id`,`active_teller_id`),
  KEY `ix_teller_sessions_business_date_status` (`tenant_id`,`business_date`,`status`),
  CONSTRAINT `fk_teller_sessions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_sessions_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_sessions_teller_id` FOREIGN KEY (`tenant_id`,`teller_id`) REFERENCES `tellers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_sessions_opened_by` FOREIGN KEY (`tenant_id`,`opened_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_sessions_closed_by` FOREIGN KEY (`tenant_id`,`closed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_sessions_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_teller_sessions_diff` CHECK (difference IS NULL OR difference = counted_closing - expected_closing)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Till opening, counting and closing';

CREATE TABLE `teller_cash_counts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NOT NULL,
  `count_type` ENUM('closing','opening','spot') NOT NULL DEFAULT 'closing',
  `denomination` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `quantity` INT UNSIGNED NOT NULL DEFAULT 0,
  `line_total` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_teller_cash_counts_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_teller_cash_counts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_cash_counts_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_teller_cash_counts_total` CHECK (line_total = denomination * quantity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Count by denomination';

CREATE TABLE `bank_accounts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `bank_name` VARCHAR(150) NOT NULL,
  `branch_name` VARCHAR(150) NULL DEFAULT NULL,
  `branch_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `account_name` VARCHAR(190) NOT NULL,
  `account_number` VARCHAR(60) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_bank_accounts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_bank_accounts_bank_name_account_number` (`tenant_id`,`bank_name`,`account_number`),
  CONSTRAINT `fk_bank_accounts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_bank_accounts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_bank_accounts_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Institution bank accounts';

CREATE TABLE `cash_transfers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled','dispatched','rejected') NOT NULL DEFAULT 'pending_approval',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `from_cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `to_cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `transfer_type` ENUM('vault_to_till','till_to_vault','till_to_till','branch_transfer','bank_deposit','bank_withdrawal','vault_to_vault') NOT NULL DEFAULT 'vault_to_till',
  `from_bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `to_bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `purpose` VARCHAR(200) NULL DEFAULT NULL,
  `carrier` VARCHAR(120) NULL DEFAULT NULL,
  `dispatched_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `dispatched_at` DATETIME NULL DEFAULT NULL,
  `bank_reference` VARCHAR(80) NULL DEFAULT NULL,
  `bank_date` DATE NULL DEFAULT NULL,
  `slip_path` VARCHAR(255) NULL DEFAULT NULL,
  `slip_name` VARCHAR(255) NULL DEFAULT NULL,
  `slip_sha256` CHAR(64) NULL DEFAULT NULL,
  `slip_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_at` DATETIME NULL DEFAULT NULL,
  `closed_reason` VARCHAR(500) NULL DEFAULT NULL,
  `received_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `received_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_transfers_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_transfers_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_cash_transfers_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_cash_transfers_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_cash_transfers_from_status` (`tenant_id`,`from_cash_account_id`,`status`),
  KEY `ix_cash_transfers_to_status` (`tenant_id`,`to_cash_account_id`,`status`),
  KEY `ix_cash_transfers_from_bank` (`tenant_id`,`from_bank_account_id`,`status`),
  CONSTRAINT `fk_cash_transfers_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `cash_transfers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_from_cash_account_id` FOREIGN KEY (`tenant_id`,`from_cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_to_cash_account_id` FOREIGN KEY (`tenant_id`,`to_cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_received_by` FOREIGN KEY (`tenant_id`,`received_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_from_bank_account_id` FOREIGN KEY (`tenant_id`,`from_bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_to_bank_account_id` FOREIGN KEY (`tenant_id`,`to_bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_dispatched_by` FOREIGN KEY (`tenant_id`,`dispatched_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_slip_by` FOREIGN KEY (`tenant_id`,`slip_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transfers_closed_by` FOREIGN KEY (`tenant_id`,`closed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_transfers_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_cash_transfers_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_cash_transfers_amount` CHECK (amount > 0),
  CONSTRAINT `ck_cash_transfers_accounts` CHECK ((from_cash_account_id IS NULL) <> (from_bank_account_id IS NULL) AND (to_cash_account_id IS NULL) <> (to_bank_account_id IS NULL) AND (from_cash_account_id IS NOT NULL OR to_cash_account_id IS NOT NULL) AND (from_cash_account_id IS NULL OR to_cash_account_id IS NULL OR from_cash_account_id <> to_cash_account_id))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Vault, till and custodian transfers';

CREATE TABLE `cash_transactions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `direction` ENUM('in','out') NOT NULL,
  `txn_type` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `source_type` VARCHAR(40) NOT NULL,
  `source_reference` VARCHAR(80) NULL DEFAULT NULL,
  `balance_after` DECIMAL(19,4) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_transactions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_transactions_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_cash_transactions_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_cash_transactions_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_cash_transactions_cash_account_id_txn_date` (`tenant_id`,`cash_account_id`,`txn_date`),
  KEY `ix_cash_transactions_source_type_source_reference` (`tenant_id`,`source_type`,`source_reference`),
  CONSTRAINT `fk_cash_transactions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `cash_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_transactions_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_transactions_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_cash_transactions_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_cash_transactions_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='All cash movements';

CREATE TABLE `teller_exceptions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NOT NULL,
  `exception_type` ENUM('shortage','overage') NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `explanation` VARCHAR(500) NOT NULL,
  `authorised_by` BIGINT UNSIGNED NOT NULL,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_teller_exceptions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_teller_exceptions_teller_session_id` (`tenant_id`,`teller_session_id`),
  CONSTRAINT `fk_teller_exceptions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_exceptions_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_exceptions_authorised_by` FOREIGN KEY (`tenant_id`,`authorised_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_teller_exceptions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_teller_exceptions_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Authorised shortages and overages';

CREATE TABLE `cash_counts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `opening` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `received` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `on_the_way` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `expected` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `counted` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `difference` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `counted_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_counts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_counts_reference` (`tenant_id`,`reference`),
  KEY `ix_cash_counts_account_date` (`tenant_id`,`cash_account_id`,`business_date`),
  CONSTRAINT `fk_cash_counts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_counted_by` FOREIGN KEY (`tenant_id`,`counted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_counts_expected` CHECK (expected = opening + received - paid - on_the_way),
  CONSTRAINT `ck_cash_counts_difference` CHECK (difference = counted - expected)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Counts of vaults and tills during the day';

CREATE TABLE `cash_count_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `cash_count_id` BIGINT UNSIGNED NOT NULL,
  `denomination` DECIMAL(19,4) NOT NULL,
  `quantity` INT UNSIGNED NOT NULL,
  `line_total` DECIMAL(19,4) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_count_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_count_lines_note` (`tenant_id`,`cash_count_id`,`denomination`),
  CONSTRAINT `fk_cash_count_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_count_lines_cash_count_id` FOREIGN KEY (`tenant_id`,`cash_count_id`) REFERENCES `cash_counts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_count_lines_total` CHECK (line_total = denomination * quantity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Notes and coins of a count';

CREATE TABLE `cash_cases` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `cash_count_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_date` DATE NOT NULL,
  `kind` ENUM('shortage','overage') NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `staff_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `status` ENUM('open','proposed','resolved') NOT NULL DEFAULT 'open',
  `proposal` ENUM('written_off','recovered','found','kept','returned','entry') NULL DEFAULT NULL,
  `proposed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `proposed_at` DATETIME NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_cases_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_cases_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_cash_cases_cash_count_id` (`tenant_id`,`cash_count_id`),
  UNIQUE KEY `uq_cash_cases_journal_entry_id` (`tenant_id`,`journal_entry_id`),
  KEY `ix_cash_cases_status` (`tenant_id`,`status`,`cash_account_id`),
  CONSTRAINT `fk_cash_cases_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_cash_count_id` FOREIGN KEY (`tenant_id`,`cash_count_id`) REFERENCES `cash_counts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_staff_user_id` FOREIGN KEY (`tenant_id`,`staff_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_proposed_by` FOREIGN KEY (`tenant_id`,`proposed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_cases_amount` CHECK (amount > 0),
  CONSTRAINT `ck_cash_cases_decided` CHECK (status <> 'resolved' OR (decided_by IS NOT NULL AND proposal IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Cash shortages and overages under investigation';

CREATE TABLE `cash_case_notes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `cash_case_id` BIGINT UNSIGNED NOT NULL,
  `kind` ENUM('explanation','note','finding','proposal','sent_back','decision','adjustment') NOT NULL,
  `body` VARCHAR(1000) NOT NULL,
  `file_path` VARCHAR(255) NULL DEFAULT NULL,
  `file_name` VARCHAR(255) NULL DEFAULT NULL,
  `file_sha256` CHAR(64) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_case_notes_tenant_row` (`tenant_id`,`id`),
  KEY `ix_cash_case_notes_case` (`tenant_id`,`cash_case_id`,`id`),
  CONSTRAINT `fk_cash_case_notes_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_case_notes_cash_case_id` FOREIGN KEY (`tenant_id`,`cash_case_id`) REFERENCES `cash_cases` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_case_notes_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='What was said, found and decided about a cash difference';

-- --------------------------------------------------------------------
-- SAVINGS AND SUSU
-- --------------------------------------------------------------------

CREATE TABLE `savings_accounts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `account_number` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `savings_product_id` BIGINT UNSIGNED NOT NULL,
  `account_name` VARCHAR(190) NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `ledger_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `hold_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `overdraft_limit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `accrued_interest` DECIMAL(24,10) NOT NULL DEFAULT 0,
  `status` ENUM('pending','active','dormant','frozen','closed') NOT NULL DEFAULT 'pending',
  `signing_rule` ENUM('single','any','all','minimum') NOT NULL DEFAULT 'single',
  `min_signatories` INT UNSIGNED NOT NULL DEFAULT 1,
  `target_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `target_date` DATE NULL DEFAULT NULL,
  `opened_on` DATE NOT NULL,
  `last_transaction_on` DATE NULL DEFAULT NULL,
  `closed_on` DATE NULL DEFAULT NULL,
  `opened_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_accounts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_accounts_account_number` (`tenant_id`,`account_number`),
  KEY `ix_savings_accounts_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  KEY `ix_savings_accounts_branch_id_status` (`tenant_id`,`branch_id`,`status`),
  CONSTRAINT `fk_savings_accounts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_accounts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_accounts_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_accounts_savings_product_id` FOREIGN KEY (`tenant_id`,`savings_product_id`) REFERENCES `savings_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_accounts_opened_by` FOREIGN KEY (`tenant_id`,`opened_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_savings_accounts_floor` CHECK (ledger_balance + overdraft_limit >= 0),
  CONSTRAINT `ck_savings_accounts_hold` CHECK (hold_amount >= 0 AND overdraft_limit >= 0),
  CONSTRAINT `ck_savings_accounts_closed` CHECK (status <> 'closed' OR ledger_balance = 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Savings accounts, balances and status';

CREATE TABLE `savings_account_signatories` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `is_mandatory` TINYINT(1) NOT NULL DEFAULT 0,
  `signature_path` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('active','removed') NOT NULL DEFAULT 'active',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_account_signatories_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_account_signatories_savings_account_id_c_41f99eaa` (`tenant_id`,`savings_account_id`,`customer_id`),
  CONSTRAINT `fk_savings_account_signatories_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_account_signatories_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_account_signatories_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Signing rules for joint and group accounts';

CREATE TABLE `savings_account_events` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `event_type` VARCHAR(40) NOT NULL,
  `old_status` VARCHAR(20) NULL DEFAULT NULL,
  `new_status` VARCHAR(20) NULL DEFAULT NULL,
  `reason` VARCHAR(500) NOT NULL,
  `performed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approval_request_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_account_events_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_savings_account_events_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_account_events_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_account_events_performed_by` FOREIGN KEY (`tenant_id`,`performed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_account_events_approval_request_id` FOREIGN KEY (`tenant_id`,`approval_request_id`) REFERENCES `approval_requests` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Status history of savings accounts';

CREATE TABLE `savings_holds` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `reason` VARCHAR(255) NOT NULL,
  `source_type` VARCHAR(40) NULL DEFAULT NULL,
  `source_reference` VARCHAR(80) NULL DEFAULT NULL,
  `status` ENUM('active','released','consumed') NOT NULL DEFAULT 'active',
  `expires_at` DATETIME NULL DEFAULT NULL,
  `placed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `released_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `released_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_holds_tenant_row` (`tenant_id`,`id`),
  KEY `ix_savings_holds_savings_account_id_status` (`tenant_id`,`savings_account_id`,`status`),
  CONSTRAINT `fk_savings_holds_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_holds_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_holds_placed_by` FOREIGN KEY (`tenant_id`,`placed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_holds_released_by` FOREIGN KEY (`tenant_id`,`released_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_savings_holds_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Amounts reserved or blocked';

CREATE TABLE `savings_transactions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `direction` ENUM('credit','debit') NOT NULL,
  `txn_type` ENUM('deposit','withdrawal','transfer_in','transfer_out','fee','interest','loan_disbursement','loan_repayment','susu_payout','fixed_deposit','adjustment') NOT NULL,
  `balance_after` DECIMAL(19,4) NULL DEFAULT NULL,
  `transfer_group` VARCHAR(40) NULL DEFAULT NULL,
  `counterparty_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `fee_definition_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `interest_from` DATE NULL DEFAULT NULL,
  `interest_to` DATE NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_transactions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_transactions_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_savings_transactions_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_savings_transactions_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_savings_transactions_savings_account_id_txn_date_id` (`tenant_id`,`savings_account_id`,`txn_date`,`id`),
  KEY `ix_savings_transactions_transfer_group` (`tenant_id`,`transfer_group`),
  KEY `ix_savings_transactions_txn_type_txn_date` (`tenant_id`,`txn_type`,`txn_date`),
  CONSTRAINT `fk_savings_transactions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `savings_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_counterparty_account_id` FOREIGN KEY (`tenant_id`,`counterparty_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_transactions_fee_definition_id` FOREIGN KEY (`tenant_id`,`fee_definition_id`) REFERENCES `fee_definitions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_savings_transactions_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_savings_transactions_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_savings_transactions_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Savings account movements';

CREATE TABLE `savings_interest_accruals` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `accrual_date` DATE NOT NULL,
  `balance_used` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `annual_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `amount` DECIMAL(24,10) NOT NULL DEFAULT 0,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_interest_accruals_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_interest_accruals_savings_account_id_accrual_date` (`tenant_id`,`savings_account_id`,`accrual_date`),
  CONSTRAINT `fk_savings_interest_accruals_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_interest_accruals_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_interest_accruals_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='One interest accrual per account and day';

CREATE TABLE `savings_schedules` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `savings_account_id` BIGINT UNSIGNED NOT NULL,
  `due_date` DATE NOT NULL,
  `expected_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `received_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('due','part_paid','paid','missed','waived') NOT NULL DEFAULT 'due',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_savings_schedules_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_savings_schedules_savings_account_id_due_date` (`tenant_id`,`savings_account_id`,`due_date`),
  KEY `ix_savings_schedules_status_due_date` (`tenant_id`,`status`,`due_date`),
  CONSTRAINT `fk_savings_schedules_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_savings_schedules_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_savings_schedules_amounts` CHECK (expected_amount > 0 AND received_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Expected recurring contributions';

CREATE TABLE `collection_routes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `area` VARCHAR(190) NULL DEFAULT NULL,
  `collection_days` VARCHAR(60) NULL DEFAULT NULL,
  `target_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_collection_routes_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_collection_routes_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_collection_routes_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collection_routes_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Collection areas, days and targets';

CREATE TABLE `collector_assignments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `route_id` BIGINT UNSIGNED NOT NULL,
  `collector_user_id` BIGINT UNSIGNED NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `assigned_from` DATE NOT NULL,
  `assigned_to` DATE NULL DEFAULT NULL,
  `assigned_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_collector_assignments_tenant_row` (`tenant_id`,`id`),
  KEY `ix_collector_assignments_collector_user_id_assigned_from` (`tenant_id`,`collector_user_id`,`assigned_from`),
  CONSTRAINT `fk_collector_assignments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_assignments_route_id` FOREIGN KEY (`tenant_id`,`route_id`) REFERENCES `collection_routes` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_assignments_collector_user_id` FOREIGN KEY (`tenant_id`,`collector_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_assignments_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_assignments_assigned_by` FOREIGN KEY (`tenant_id`,`assigned_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_collector_assignments_dates` CHECK (assigned_to IS NULL OR assigned_to >= assigned_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Collector and route history';

CREATE TABLE `susu_accounts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `account_number` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `susu_product_id` BIGINT UNSIGNED NOT NULL,
  `route_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `linked_savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `contribution_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `currency` CHAR(3) NOT NULL,
  `balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `cycle_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `cycle_start` DATE NOT NULL,
  `cycle_end` DATE NULL DEFAULT NULL,
  `status` ENUM('active','suspended','completed','closed') NOT NULL DEFAULT 'active',
  `opened_on` DATE NOT NULL,
  `opened_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_susu_accounts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_susu_accounts_account_number` (`tenant_id`,`account_number`),
  KEY `ix_susu_accounts_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  KEY `ix_susu_accounts_route_id_status` (`tenant_id`,`route_id`,`status`),
  CONSTRAINT `fk_susu_accounts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_susu_product_id` FOREIGN KEY (`tenant_id`,`susu_product_id`) REFERENCES `susu_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_route_id` FOREIGN KEY (`tenant_id`,`route_id`) REFERENCES `collection_routes` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_linked_savings_account_id` FOREIGN KEY (`tenant_id`,`linked_savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_accounts_opened_by` FOREIGN KEY (`tenant_id`,`opened_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_susu_accounts_amounts` CHECK (contribution_amount > 0 AND balance >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Susu accounts';

CREATE TABLE `susu_schedules` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `susu_account_id` BIGINT UNSIGNED NOT NULL,
  `cycle_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `sequence_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `due_date` DATE NOT NULL,
  `expected_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `received_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('due','part_paid','paid','missed','waived') NOT NULL DEFAULT 'due',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_susu_schedules_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_susu_schedules_susu_account_id_cycle_no_sequence_no` (`tenant_id`,`susu_account_id`,`cycle_no`,`sequence_no`),
  KEY `ix_susu_schedules_due_date_status` (`tenant_id`,`due_date`,`status`),
  CONSTRAINT `fk_susu_schedules_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_schedules_susu_account_id` FOREIGN KEY (`tenant_id`,`susu_account_id`) REFERENCES `susu_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_susu_schedules_amounts` CHECK (expected_amount > 0 AND received_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Expected Susu contributions';

CREATE TABLE `collector_remittances` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `collector_user_id` BIGINT UNSIGNED NOT NULL,
  `from_cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `expected_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `difference` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `difference_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_collector_remittances_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_collector_remittances_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_collector_remittances_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_collector_remittances_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_collector_remittances_collector_user_id_txn_date` (`tenant_id`,`collector_user_id`,`txn_date`),
  CONSTRAINT `fk_collector_remittances_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `collector_remittances` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_collector_user_id` FOREIGN KEY (`tenant_id`,`collector_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_from_cash_account_id` FOREIGN KEY (`tenant_id`,`from_cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_collector_remittances_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_collector_remittances_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_collector_remittances_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_collector_remittances_amount` CHECK (amount > 0),
  CONSTRAINT `ck_collector_remittances_diff` CHECK (difference = amount - expected_amount),
  CONSTRAINT `ck_collector_remittances_explained` CHECK (difference = 0 OR difference_reason IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Collector cash handed to a teller';

CREATE TABLE `susu_collections` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `susu_account_id` BIGINT UNSIGNED NOT NULL,
  `collector_user_id` BIGINT UNSIGNED NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `remittance_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `receipt_number` VARCHAR(40) NOT NULL,
  `cycle_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `contributions_count` INT UNSIGNED NOT NULL DEFAULT 1,
  `balance_after` DECIMAL(19,4) NULL DEFAULT NULL,
  `confirmation_method` VARCHAR(40) NULL DEFAULT NULL,
  `device_id` VARCHAR(80) NULL DEFAULT NULL,
  `device_txn_id` VARCHAR(80) NULL DEFAULT NULL,
  `captured_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_susu_collections_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_susu_collections_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_susu_collections_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_susu_collections_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  UNIQUE KEY `uq_susu_collections_receipt_number` (`tenant_id`,`receipt_number`),
  UNIQUE KEY `uq_susu_collections_device_id_device_txn_id` (`tenant_id`,`device_id`,`device_txn_id`),
  KEY `ix_susu_collections_collector_user_id_txn_date` (`tenant_id`,`collector_user_id`,`txn_date`),
  KEY `ix_susu_collections_susu_account_id_txn_date` (`tenant_id`,`susu_account_id`,`txn_date`),
  CONSTRAINT `fk_susu_collections_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `susu_collections` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_susu_account_id` FOREIGN KEY (`tenant_id`,`susu_account_id`) REFERENCES `susu_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_collector_user_id` FOREIGN KEY (`tenant_id`,`collector_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_collections_remittance_id` FOREIGN KEY (`tenant_id`,`remittance_id`) REFERENCES `collector_remittances` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_susu_collections_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_susu_collections_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_susu_collections_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Susu contributions collected';

CREATE TABLE `susu_payouts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `susu_account_id` BIGINT UNSIGNED NOT NULL,
  `cycle_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `gross_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `commission_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `payout_method` ENUM('cash','savings','mobile_money','bank') NOT NULL DEFAULT 'cash',
  `savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_susu_payouts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_susu_payouts_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_susu_payouts_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_susu_payouts_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  CONSTRAINT `fk_susu_payouts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `susu_payouts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_susu_account_id` FOREIGN KEY (`tenant_id`,`susu_account_id`) REFERENCES `susu_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_susu_payouts_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_susu_payouts_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_susu_payouts_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_susu_payouts_amount` CHECK (amount >= 0),
  CONSTRAINT `ck_susu_payouts_net` CHECK (amount = gross_amount - commission_amount AND commission_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Susu cycle payouts and commission';

-- --------------------------------------------------------------------
-- LENDING
-- --------------------------------------------------------------------

CREATE TABLE `group_loans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_id` BIGINT UNSIGNED NOT NULL,
  `requested_amount` DECIMAL(19,4) NOT NULL,
  `approved_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `applied_on` DATE NOT NULL,
  `purpose` VARCHAR(255) NOT NULL,
  `fee_required` DECIMAL(19,4) NULL DEFAULT NULL,
  `fee_used` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('in_review','approved','returned','rejected','withdrawn') NOT NULL DEFAULT 'in_review',
  `decision_note` VARCHAR(500) NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_group_loans_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_group_loans_reference` (`tenant_id`,`reference`),
  KEY `ix_group_loans_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  CONSTRAINT `fk_group_loans_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_group_loans_amount` CHECK (requested_amount > 0 AND fee_used >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loans asked for by a group: one application and one loan for each member who borrows';

CREATE TABLE `loan_applications` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `application_number` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_id` BIGINT UNSIGNED NOT NULL,
  `requested_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `requested_term` INT UNSIGNED NOT NULL DEFAULT 1,
  `applied_on` DATE NULL DEFAULT NULL,
  `repayment_frequency` ENUM('monthly','daily','weekly','biweekly','quarterly','bullet') NULL DEFAULT NULL,
  `first_repayment_on` DATE NULL DEFAULT NULL,
  `last_repayment_on` DATE NULL DEFAULT NULL,
  `gf_percent` DECIMAL(9,6) NULL DEFAULT NULL,
  `gf_required` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `group_loan_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `fee_required` DECIMAL(19,4) NULL DEFAULT NULL,
  `fee_used` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `purpose` VARCHAR(255) NOT NULL,
  `monthly_income` DECIMAL(19,4) NULL DEFAULT NULL,
  `existing_debt` DECIMAL(19,4) NULL DEFAULT NULL,
  `monthly_expenses` DECIMAL(19,4) NULL DEFAULT NULL,
  `other_repayments` DECIMAL(19,4) NULL DEFAULT NULL,
  `officer_comment` VARCHAR(1000) NULL DEFAULT NULL,
  `employment_details` VARCHAR(255) NULL DEFAULT NULL,
  `area_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `assigned_officer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `current_stage_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `approved_term` INT UNSIGNED NULL DEFAULT NULL,
  `status` ENUM('draft','submitted','in_review','approved','rejected','withdrawn','expired','disbursed') NOT NULL DEFAULT 'draft',
  `submitted_at` DATETIME NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_applications_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_applications_application_number` (`tenant_id`,`application_number`),
  KEY `ix_loan_applications_status_branch_id` (`tenant_id`,`status`,`branch_id`),
  KEY `ix_loan_applications_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  CONSTRAINT `fk_loan_applications_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_area_id` FOREIGN KEY (`tenant_id`,`area_id`) REFERENCES `areas` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_assigned_officer_id` FOREIGN KEY (`tenant_id`,`assigned_officer_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_current_stage_id` FOREIGN KEY (`tenant_id`,`current_stage_id`) REFERENCES `loan_product_stages` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_applications_group_loan_id` FOREIGN KEY (`tenant_id`,`group_loan_id`) REFERENCES `group_loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_applications_amount` CHECK (requested_amount > 0 AND requested_term > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan requests';

CREATE TABLE `loan_application_members` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `requested_share` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `approved_share` DECIMAL(19,4) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_application_members_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_application_members_loan_application_id_customer_id` (`tenant_id`,`loan_application_id`,`customer_id`),
  CONSTRAINT `fk_loan_application_members_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_application_members_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_application_members_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_application_members_share` CHECK (requested_share > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Shares in a group loan';

CREATE TABLE `loan_assessments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `total_income` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `total_expenses` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `existing_repayments` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `proposed_instalment` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `debt_service_ratio` DECIMAL(9,6) NULL DEFAULT NULL,
  `score` DECIMAL(9,6) NULL DEFAULT NULL,
  `eligibility_results` JSON NULL,
  `recommendation` ENUM('approve','decline','refer') NOT NULL,
  `recommended_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `comments` TEXT NULL,
  `assessed_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_assessments_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_loan_assessments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_assessments_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_assessments_assessed_by` FOREIGN KEY (`tenant_id`,`assessed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Affordability and credit assessment';

CREATE TABLE `loan_approvals` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_stage_id` BIGINT UNSIGNED NOT NULL,
  `decision` ENUM('approved','rejected','returned') NOT NULL,
  `approved_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `approved_term` INT UNSIGNED NULL DEFAULT NULL,
  `comment` VARCHAR(500) NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NOT NULL,
  `is_self_exception` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_approvals_tenant_row` (`tenant_id`,`id`),
  KEY `ix_loan_approvals_loan_application_id_loan_product_stage_id` (`tenant_id`,`loan_application_id`,`loan_product_stage_id`),
  CONSTRAINT `fk_loan_approvals_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_approvals_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_approvals_loan_product_stage_id` FOREIGN KEY (`tenant_id`,`loan_product_stage_id`) REFERENCES `loan_product_stages` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_approvals_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Decision at each approval stage';

CREATE TABLE `loan_documents` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `document_type` VARCHAR(60) NOT NULL,
  `storage_path` VARCHAR(255) NOT NULL,
  `original_name` VARCHAR(255) NOT NULL,
  `mime_type` VARCHAR(100) NOT NULL,
  `size_bytes` BIGINT UNSIGNED NOT NULL,
  `sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `status` ENUM('pending','approved','rejected','archived') NOT NULL DEFAULT 'pending',
  `uploaded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_documents_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_documents_storage_path` (`storage_path`),
  CONSTRAINT `fk_loan_documents_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_documents_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_documents_uploaded_by` FOREIGN KEY (`tenant_id`,`uploaded_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan supporting documents';

CREATE TABLE `loans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `loan_number` VARCHAR(40) NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_id` BIGINT UNSIGNED NOT NULL,
  `officer_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `repayment_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `currency` CHAR(3) NOT NULL,
  `principal_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_method` VARCHAR(40) NOT NULL,
  `interest_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `rate_period` VARCHAR(20) NOT NULL,
  `term_count` INT UNSIGNED NOT NULL DEFAULT 1,
  `repayment_frequency` VARCHAR(20) NOT NULL,
  `terms_snapshot` JSON NOT NULL,
  `principal_outstanding` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_outstanding` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `fees_outstanding` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_outstanding` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `accrued_interest` DECIMAL(24,10) NOT NULL DEFAULT 0,
  `status` ENUM('pending_disbursement','active','in_arrears','closed','restructured','written_off','cancelled') NOT NULL DEFAULT 'pending_disbursement',
  `accrual_suspended` TINYINT(1) NOT NULL DEFAULT 0,
  `days_overdue` INT UNSIGNED NOT NULL DEFAULT 0,
  `arrears_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `disbursed_on` DATE NULL DEFAULT NULL,
  `first_due_on` DATE NULL DEFAULT NULL,
  `matures_on` DATE NULL DEFAULT NULL,
  `closed_on` DATE NULL DEFAULT NULL,
  `refinanced_from_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loans_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loans_loan_number` (`tenant_id`,`loan_number`),
  UNIQUE KEY `uq_loans_loan_application_id` (`tenant_id`,`loan_application_id`),
  KEY `ix_loans_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  KEY `ix_loans_branch_id_status` (`tenant_id`,`branch_id`,`status`),
  KEY `ix_loans_officer_user_id_status` (`tenant_id`,`officer_user_id`,`status`),
  KEY `ix_loans_days_overdue` (`tenant_id`,`days_overdue`),
  CONSTRAINT `fk_loans_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_officer_user_id` FOREIGN KEY (`tenant_id`,`officer_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_repayment_account_id` FOREIGN KEY (`tenant_id`,`repayment_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loans_refinanced_from_id` FOREIGN KEY (`tenant_id`,`refinanced_from_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loans_principal` CHECK (principal_amount > 0 AND principal_outstanding >= 0 AND principal_outstanding <= principal_amount),
  CONSTRAINT `ck_loans_components` CHECK (interest_outstanding >= 0 AND fees_outstanding >= 0 AND penalty_outstanding >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan contracts with a copy of the approved rules';

CREATE TABLE `loan_guarantors` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `id_type` VARCHAR(40) NULL DEFAULT NULL,
  `id_number` VARCHAR(60) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `relationship` VARCHAR(60) NULL DEFAULT NULL,
  `occupation` VARCHAR(100) NULL DEFAULT NULL,
  `workplace` VARCHAR(150) NULL DEFAULT NULL,
  `photo_path` VARCHAR(255) NULL DEFAULT NULL,
  `customer_guarantor_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `guaranteed_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('pending','verified','rejected','released') NOT NULL DEFAULT 'pending',
  `released_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_guarantors_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_loan_guarantors_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_guarantors_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_guarantors_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_guarantors_customer_guarantor_id` FOREIGN KEY (`tenant_id`,`customer_guarantor_id`) REFERENCES `customer_guarantors` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_guarantors_amount` CHECK (guaranteed_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Guarantors and commitments';

CREATE TABLE `loan_collateral` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_application_id` BIGINT UNSIGNED NOT NULL,
  `collateral_type` VARCHAR(60) NOT NULL,
  `description` VARCHAR(500) NOT NULL,
  `owner_name` VARCHAR(150) NULL DEFAULT NULL,
  `serial_or_title_number` VARCHAR(100) NULL DEFAULT NULL,
  `location` VARCHAR(255) NULL DEFAULT NULL,
  `storage_path` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('pending','held','released','realised','rejected') NOT NULL DEFAULT 'pending',
  `release_condition` VARCHAR(255) NULL DEFAULT NULL,
  `released_at` DATETIME NULL DEFAULT NULL,
  `released_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_collateral_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_loan_collateral_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_collateral_loan_application_id` FOREIGN KEY (`tenant_id`,`loan_application_id`) REFERENCES `loan_applications` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_collateral_released_by` FOREIGN KEY (`tenant_id`,`released_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Security and release status';

CREATE TABLE `loan_collateral_valuations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `collateral_id` BIGINT UNSIGNED NOT NULL,
  `valued_on` DATE NOT NULL,
  `market_value` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `forced_sale_value` DECIMAL(19,4) NULL DEFAULT NULL,
  `valuer_name` VARCHAR(150) NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `recorded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_collateral_valuations_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_loan_collateral_valuations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_collateral_valuations_collateral_id` FOREIGN KEY (`tenant_id`,`collateral_id`) REFERENCES `loan_collateral` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_collateral_valuations_recorded_by` FOREIGN KEY (`tenant_id`,`recorded_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_collateral_valuations_value` CHECK (market_value >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Collateral valuation history';

CREATE TABLE `loan_disbursements` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `method` ENUM('savings','cash','bank','mobile_money') NOT NULL,
  `fees_deducted` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `net_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `bank_reference` VARCHAR(100) NULL DEFAULT NULL,
  `officer_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `received_by` VARCHAR(150) NULL DEFAULT NULL,
  `received_id` VARCHAR(100) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_disbursements_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_disbursements_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_disbursements_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_disbursements_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_loan_disbursements_loan_id` (`tenant_id`,`loan_id`),
  CONSTRAINT `fk_loan_disbursements_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_disbursements` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_disbursements_officer_user_id` FOREIGN KEY (`tenant_id`,`officer_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_disbursements_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_disbursements_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_disbursements_amount` CHECK (amount > 0),
  CONSTRAINT `ck_loan_disbursements_net` CHECK (net_amount = amount - fees_deducted AND fees_deducted >= 0 AND net_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan money released';

CREATE TABLE `loan_schedules` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `version_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `reason` ENUM('original','reschedule','restructure','prepayment') NOT NULL DEFAULT 'original',
  `is_current` TINYINT(1) NOT NULL DEFAULT 1,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `current_loan_id` BIGINT UNSIGNED GENERATED ALWAYS AS (CASE WHEN is_current = 1 THEN loan_id ELSE NULL END) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_schedules_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_schedules_loan_id_version_no` (`tenant_id`,`loan_id`,`version_no`),
  UNIQUE KEY `uq_loan_schedules_current_loan_id` (`tenant_id`,`current_loan_id`),
  CONSTRAINT `fk_loan_schedules_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_schedules_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_schedules_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Repayment schedule versions';

CREATE TABLE `loan_schedule_items` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_schedule_id` BIGINT UNSIGNED NOT NULL,
  `instalment_no` INT UNSIGNED NOT NULL DEFAULT 1,
  `due_date` DATE NOT NULL,
  `opening_principal` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `principal_due` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_due` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `fees_due` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_due` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `principal_paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `fees_paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `closing_principal` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('pending','part_paid','paid','overdue','waived') NOT NULL DEFAULT 'pending',
  `paid_on` DATE NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_schedule_items_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_schedule_items_loan_schedule_id_instalment_no` (`tenant_id`,`loan_schedule_id`,`instalment_no`),
  KEY `ix_loan_schedule_items_due_date_status` (`tenant_id`,`due_date`,`status`),
  CONSTRAINT `fk_loan_schedule_items_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_schedule_items_loan_schedule_id` FOREIGN KEY (`tenant_id`,`loan_schedule_id`) REFERENCES `loan_schedules` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_schedule_items_paid` CHECK (principal_paid BETWEEN 0 AND principal_due AND interest_paid BETWEEN 0 AND interest_due AND fees_paid BETWEEN 0 AND fees_due AND penalty_paid BETWEEN 0 AND penalty_due),
  CONSTRAINT `ck_loan_schedule_items_principal` CHECK (closing_principal = opening_principal - principal_due)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Instalments by component';

CREATE TABLE `loan_repayments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `repayment_type` ENUM('regular','partial','advance','early_settlement','recovery') NOT NULL DEFAULT 'regular',
  `method` ENUM('cash','savings','bank','mobile_money','gf','transfer') NOT NULL,
  `principal_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `fees_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `overpayment_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_repayments_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_repayments_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_repayments_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_repayments_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_loan_repayments_loan_id_txn_date` (`tenant_id`,`loan_id`,`txn_date`),
  CONSTRAINT `fk_loan_repayments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_repayments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayments_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_repayments_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_repayments_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_repayments_amount` CHECK (amount > 0),
  CONSTRAINT `ck_loan_repayments_split` CHECK (amount = principal_amount + interest_amount + fees_amount + penalty_amount + overpayment_amount)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan payments received';

CREATE TABLE `loan_repayment_allocations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_repayment_id` BIGINT UNSIGNED NOT NULL,
  `loan_schedule_item_id` BIGINT UNSIGNED NOT NULL,
  `component` ENUM('principal','interest','fee','penalty') NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_repayment_allocations_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_repayment_allocations_loan_repayment_id_loa_9c4b842e` (`tenant_id`,`loan_repayment_id`,`loan_schedule_item_id`,`component`),
  CONSTRAINT `fk_loan_repayment_allocations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayment_allocations_loan_repayment_id` FOREIGN KEY (`tenant_id`,`loan_repayment_id`) REFERENCES `loan_repayments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_repayment_allocations_loan_schedule_item_id` FOREIGN KEY (`tenant_id`,`loan_schedule_item_id`) REFERENCES `loan_schedule_items` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_repayment_allocations_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Repayment split by instalment and component';

CREATE TABLE `deposit_reconciliations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `savings_transaction_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_repayment_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `result` ENUM('matched','problem') NOT NULL,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `checked_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_deposit_reconciliations_tenant_row` (`tenant_id`,`id`),
  KEY `ix_deposit_reconciliations_savings_transaction_id` (`tenant_id`,`savings_transaction_id`),
  KEY `ix_deposit_reconciliations_loan_repayment_id` (`tenant_id`,`loan_repayment_id`),
  CONSTRAINT `fk_deposit_reconciliations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_savings_transaction_id` FOREIGN KEY (`tenant_id`,`savings_transaction_id`) REFERENCES `savings_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_loan_repayment_id` FOREIGN KEY (`tenant_id`,`loan_repayment_id`) REFERENCES `loan_repayments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_checked_by` FOREIGN KEY (`tenant_id`,`checked_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_deposit_reconciliations_item` CHECK ((savings_transaction_id IS NULL) <> (loan_repayment_id IS NULL)),
  CONSTRAINT `ck_deposit_reconciliations_note` CHECK (result <> 'problem' OR note IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Checks of customer deposits against receipts and cash. The latest row counts';

CREATE TABLE `balance_checks` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `gf_system` DECIMAL(19,4) NOT NULL,
  `gf_card` DECIMAL(19,4) NULL DEFAULT NULL,
  `loan_system` DECIMAL(19,4) NOT NULL,
  `loan_card` DECIMAL(19,4) NULL DEFAULT NULL,
  `result` ENUM('equal','differs') NOT NULL,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `checked_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_balance_checks_tenant_row` (`tenant_id`,`id`),
  KEY `ix_balance_checks_customer_id` (`tenant_id`,`customer_id`,`id`),
  CONSTRAINT `fk_balance_checks_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_checked_by` FOREIGN KEY (`tenant_id`,`checked_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_balance_checks_card` CHECK ((gf_card IS NOT NULL OR loan_card IS NOT NULL) AND COALESCE(gf_card, 0) >= 0 AND COALESCE(loan_card, 0) >= 0),
  CONSTRAINT `ck_balance_checks_result` CHECK ((COALESCE(gf_card, gf_system) = gf_system AND COALESCE(loan_card, loan_system) = loan_system) = (result = 'equal'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Balances of a customer compared with the card of the customer. The latest row counts';

CREATE TABLE `loan_charges` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `loan_schedule_item_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `charge_type` ENUM('fee','penalty','insurance') NOT NULL,
  `fee_definition_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `calculation_basis` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_charges_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_charges_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_charges_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_charges_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_loan_charges_loan_id_charge_type` (`tenant_id`,`loan_id`,`charge_type`),
  CONSTRAINT `fk_loan_charges_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_charges` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_loan_schedule_item_id` FOREIGN KEY (`tenant_id`,`loan_schedule_item_id`) REFERENCES `loan_schedule_items` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_charges_fee_definition_id` FOREIGN KEY (`tenant_id`,`fee_definition_id`) REFERENCES `fee_definitions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_charges_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_charges_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_charges_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan fees and penalties charged';

CREATE TABLE `loan_fee_payments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `method` ENUM('cash','transfer') NOT NULL DEFAULT 'cash',
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_fee_payments_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_fee_payments_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_fee_payments_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_fee_payments_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_loan_fee_payments_customer_id` (`tenant_id`,`customer_id`),
  CONSTRAINT `fk_loan_fee_payments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_fee_payments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_fee_payments_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_fee_payments_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_fee_payments_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Processing and application fees paid into the loan repayment account before a loan is applied for';

CREATE TABLE `fund_transfers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `source_type` ENUM('gf','loan','fee') NOT NULL,
  `source_id` BIGINT UNSIGNED NOT NULL,
  `source_reference` VARCHAR(40) NOT NULL,
  `source_date` DATE NOT NULL,
  `from_customer_id` BIGINT UNSIGNED NOT NULL,
  `target_type` ENUM('gf','loan','fee') NOT NULL,
  `target_reference` VARCHAR(40) NOT NULL,
  `to_customer_id` BIGINT UNSIGNED NOT NULL,
  `taken_reference` VARCHAR(40) NOT NULL,
  `rest_reference` VARCHAR(40) NULL DEFAULT NULL,
  `entered_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reason` VARCHAR(300) NOT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fund_transfers_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fund_transfers_reference` (`tenant_id`,`reference`),
  KEY `ix_fund_transfers_source` (`tenant_id`,`source_type`,`source_id`),
  KEY `ix_fund_transfers_txn_date` (`tenant_id`,`txn_date`),
  CONSTRAINT `fk_fund_transfers_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_from_customer_id` FOREIGN KEY (`tenant_id`,`from_customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_to_customer_id` FOREIGN KEY (`tenant_id`,`to_customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_entered_by` FOREIGN KEY (`tenant_id`,`entered_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fund_transfers_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Money of a wrong entry moved to the right account after the day was closed, by the General Manager';

CREATE TABLE `loan_interest_accruals` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `accrual_date` DATE NOT NULL,
  `principal_used` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `rate_used` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `amount` DECIMAL(24,10) NOT NULL DEFAULT 0,
  `is_suspended` TINYINT(1) NOT NULL DEFAULT 0,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_interest_accruals_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_interest_accruals_loan_id_accrual_date` (`tenant_id`,`loan_id`,`accrual_date`),
  CONSTRAINT `fk_loan_interest_accruals_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_interest_accruals_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_interest_accruals_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='One interest accrual per loan and day';

CREATE TABLE `loan_restructures` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `restructure_type` ENUM('reschedule','restructure','refinance') NOT NULL,
  `reason` VARCHAR(500) NOT NULL,
  `effective_date` DATE NOT NULL,
  `old_schedule_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `new_schedule_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `new_loan_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `old_terms` JSON NULL,
  `new_terms` JSON NULL,
  `status` ENUM('pending','approved','rejected','applied') NOT NULL DEFAULT 'pending',
  `requested_by` BIGINT UNSIGNED NOT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `applied_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_restructures_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_loan_restructures_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_old_schedule_id` FOREIGN KEY (`tenant_id`,`old_schedule_id`) REFERENCES `loan_schedules` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_new_schedule_id` FOREIGN KEY (`tenant_id`,`new_schedule_id`) REFERENCES `loan_schedules` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_new_loan_id` FOREIGN KEY (`tenant_id`,`new_loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_requested_by` FOREIGN KEY (`tenant_id`,`requested_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_restructures_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Reschedule, restructure and refinance events';

CREATE TABLE `loan_write_offs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `principal_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `fees_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `justification` VARCHAR(500) NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_write_offs_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_write_offs_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_write_offs_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_write_offs_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  CONSTRAINT `fk_loan_write_offs_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_write_offs` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_write_offs_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_write_offs_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_write_offs_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_write_offs_amount` CHECK (amount > 0),
  CONSTRAINT `ck_loan_write_offs_split` CHECK (amount = principal_amount + interest_amount + fees_amount + penalty_amount)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan write-offs';

CREATE TABLE `loan_recovery_actions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `action_type` ENUM('call','visit','sms','letter','legal','collateral','other') NOT NULL DEFAULT 'call',
  `action_date` DATE NOT NULL,
  `outcome` VARCHAR(500) NULL DEFAULT NULL,
  `promised_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `promised_date` DATE NULL DEFAULT NULL,
  `next_action_date` DATE NULL DEFAULT NULL,
  `performed_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_recovery_actions_tenant_row` (`tenant_id`,`id`),
  KEY `ix_loan_recovery_actions_next_action_date` (`tenant_id`,`next_action_date`),
  CONSTRAINT `fk_loan_recovery_actions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_recovery_actions_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_recovery_actions_performed_by` FOREIGN KEY (`tenant_id`,`performed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Follow-ups, promises and recovery work';

CREATE TABLE `loan_provision_rules` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `classification` VARCHAR(60) NOT NULL,
  `min_days_overdue` INT UNSIGNED NOT NULL DEFAULT 0,
  `max_days_overdue` INT UNSIGNED NULL DEFAULT NULL,
  `provision_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_provision_rules_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_provision_rules_min_days_overdue_effective_from` (`tenant_id`,`min_days_overdue`,`effective_from`),
  CONSTRAINT `fk_loan_provision_rules_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_provision_rules_rate` CHECK (provision_rate BETWEEN 0 AND 100)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loan classification bands with effective dates';

CREATE TABLE `loan_provisions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `loan_id` BIGINT UNSIGNED NOT NULL,
  `financial_period_id` BIGINT UNSIGNED NOT NULL,
  `run_number` INT UNSIGNED NOT NULL DEFAULT 1,
  `classification` VARCHAR(60) NOT NULL,
  `days_overdue` INT UNSIGNED NOT NULL DEFAULT 0,
  `exposure` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `provision_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `provision_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_provisions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_provisions_loan_id_financial_period_id_run_number` (`tenant_id`,`loan_id`,`financial_period_id`,`run_number`),
  CONSTRAINT `fk_loan_provisions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_provisions_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_provisions_financial_period_id` FOREIGN KEY (`tenant_id`,`financial_period_id`) REFERENCES `financial_periods` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_provisions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Period-end provision results';

-- --------------------------------------------------------------------
-- AGENCY BANKING
-- --------------------------------------------------------------------

CREATE TABLE `agents` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `agent_code` VARCHAR(30) NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_name` VARCHAR(190) NOT NULL,
  `contact_name` VARCHAR(150) NOT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `id_type` VARCHAR(40) NULL DEFAULT NULL,
  `id_number` VARCHAR(60) NULL DEFAULT NULL,
  `territory` VARCHAR(190) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `transaction_limit` DECIMAL(19,4) NULL DEFAULT NULL,
  `daily_limit` DECIMAL(19,4) NULL DEFAULT NULL,
  `status` ENUM('pending','active','suspended','terminated') NOT NULL DEFAULT 'pending',
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agents_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_agents_agent_code` (`tenant_id`,`agent_code`),
  UNIQUE KEY `uq_agents_user_id` (`tenant_id`,`user_id`),
  CONSTRAINT `fk_agents_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agents_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agents_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agents_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agents_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Agent registration, territory and limits';

CREATE TABLE `agent_wallets` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `agent_id` BIGINT UNSIGNED NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `credit_limit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `status` ENUM('active','frozen','closed') NOT NULL DEFAULT 'active',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agent_wallets_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_agent_wallets_agent_id_currency` (`tenant_id`,`agent_id`,`currency`),
  CONSTRAINT `fk_agent_wallets_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_wallets_agent_id` FOREIGN KEY (`tenant_id`,`agent_id`) REFERENCES `agents` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_wallets_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_agent_wallets_floor` CHECK (balance + credit_limit >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Agent balances';

CREATE TABLE `agent_commission_rules` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `agent_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `service_type` VARCHAR(40) NOT NULL,
  `calculation` ENUM('percentage','fixed','tiered') NOT NULL DEFAULT 'percentage',
  `rate` DECIMAL(9,6) NULL DEFAULT NULL,
  `amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `tiers` JSON NULL,
  `min_commission` DECIMAL(19,4) NULL DEFAULT NULL,
  `max_commission` DECIMAL(19,4) NULL DEFAULT NULL,
  `effective_from` DATE NOT NULL,
  `effective_to` DATE NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agent_commission_rules_tenant_row` (`tenant_id`,`id`),
  KEY `ix_agent_commission_rules_service_type_is_active` (`tenant_id`,`service_type`,`is_active`),
  CONSTRAINT `fk_agent_commission_rules_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commission_rules_agent_id` FOREIGN KEY (`tenant_id`,`agent_id`) REFERENCES `agents` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_agent_commission_rules_value` CHECK ((calculation = 'fixed' AND amount IS NOT NULL) OR (calculation = 'percentage' AND rate IS NOT NULL) OR (calculation = 'tiered' AND tiers IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Agent commission rules with effective dates';

CREATE TABLE `agent_transactions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `agent_id` BIGINT UNSIGNED NOT NULL,
  `agent_wallet_id` BIGINT UNSIGNED NOT NULL,
  `txn_type` ENUM('deposit','withdrawal','loan_repayment','susu_collection','wallet_funding','wallet_withdrawal','commission') NOT NULL,
  `direction` ENUM('credit','debit') NOT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `balance_after` DECIMAL(19,4) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agent_transactions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_agent_transactions_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_agent_transactions_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_agent_transactions_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_agent_transactions_agent_id_txn_date` (`tenant_id`,`agent_id`,`txn_date`),
  CONSTRAINT `fk_agent_transactions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `agent_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_agent_id` FOREIGN KEY (`tenant_id`,`agent_id`) REFERENCES `agents` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_agent_wallet_id` FOREIGN KEY (`tenant_id`,`agent_wallet_id`) REFERENCES `agent_wallets` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_transactions_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_agent_transactions_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_agent_transactions_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_agent_transactions_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Agent activity';

CREATE TABLE `agent_settlements` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `agent_id` BIGINT UNSIGNED NOT NULL,
  `period_from` DATE NOT NULL,
  `period_to` DATE NOT NULL,
  `settlement_type` ENUM('agent_pays','branch_pays') NOT NULL,
  `commission_total` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agent_settlements_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_agent_settlements_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_agent_settlements_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_agent_settlements_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_agent_settlements_agent_id_period_to` (`tenant_id`,`agent_id`,`period_to`),
  CONSTRAINT `fk_agent_settlements_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `agent_settlements` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_settlements_agent_id` FOREIGN KEY (`tenant_id`,`agent_id`) REFERENCES `agents` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_agent_settlements_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_agent_settlements_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_agent_settlements_amount` CHECK (amount > 0),
  CONSTRAINT `ck_agent_settlements_dates` CHECK (period_to >= period_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Agent settlements with a branch';

CREATE TABLE `agent_commissions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `agent_id` BIGINT UNSIGNED NOT NULL,
  `agent_transaction_id` BIGINT UNSIGNED NOT NULL,
  `commission_rule_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `base_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `commission_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `earned_on` DATE NOT NULL,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_agent_commissions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_agent_commissions_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_agent_commissions_agent_id_earned_on` (`tenant_id`,`agent_id`,`earned_on`),
  CONSTRAINT `fk_agent_commissions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commissions_agent_id` FOREIGN KEY (`tenant_id`,`agent_id`) REFERENCES `agents` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commissions_agent_transaction_id` FOREIGN KEY (`tenant_id`,`agent_transaction_id`) REFERENCES `agent_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commissions_commission_rule_id` FOREIGN KEY (`tenant_id`,`commission_rule_id`) REFERENCES `agent_commission_rules` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commissions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_agent_commissions_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `agent_commissions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Commission earned by agents';

-- --------------------------------------------------------------------
-- BANKING, EXPENSES AND FIXED DEPOSITS
-- --------------------------------------------------------------------

CREATE TABLE `cashier_bankings` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `gf_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `loan_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `fee_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `shortage` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `bank_reference` VARCHAR(80) NULL DEFAULT NULL,
  `note` VARCHAR(300) NULL DEFAULT NULL,
  `reference` VARCHAR(40) NULL DEFAULT NULL,
  `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `slip_path` VARCHAR(255) NULL DEFAULT NULL,
  `status` ENUM('waiting','received','refused','cancelled') NOT NULL DEFAULT 'waiting',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `decision_note` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cashier_bankings_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cashier_bankings_reference` (`tenant_id`,`reference`),
  KEY `ix_cashier_bankings_day` (`tenant_id`,`business_date`,`user_id`),
  CONSTRAINT `fk_cashier_bankings_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cashier_bankings_parts` CHECK (gf_amount IS NULL OR (amount = gf_amount + loan_amount + fee_amount AND ((gf_amount >= 0 AND loan_amount >= 0 AND fee_amount >= 0) OR (gf_amount <= 0 AND loan_amount <= 0 AND fee_amount <= 0)))),
  CONSTRAINT `ck_cashier_bankings_amount` CHECK (amount >= 0 OR shortage = 0),
  CONSTRAINT `ck_cashier_bankings_shortage` CHECK (shortage >= 0 AND (shortage = 0 OR (shortage <= amount AND decision_note IS NOT NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Collections an officer handed in: guaranteed fund, loan repayments and fees. The accountant confirmed them against the entries of the day. Older rows may be bank slips';

CREATE TABLE `bank_statement_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `bank_account_id` BIGINT UNSIGNED NOT NULL,
  `statement_date` DATE NOT NULL,
  `value_date` DATE NULL DEFAULT NULL,
  `description` VARCHAR(255) NULL DEFAULT NULL,
  `bank_reference` VARCHAR(120) NULL DEFAULT NULL,
  `debit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `credit` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `running_balance` DECIMAL(19,4) NULL DEFAULT NULL,
  `line_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `match_status` ENUM('unmatched','matched','ignored') NOT NULL DEFAULT 'unmatched',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_bank_statement_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_bank_statement_lines_bank_account_id_line_hash` (`tenant_id`,`bank_account_id`,`line_hash`),
  KEY `ix_bank_statement_lines_match_status_statement_date` (`tenant_id`,`match_status`,`statement_date`),
  CONSTRAINT `fk_bank_statement_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_bank_statement_lines_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Imported bank statement lines';

CREATE TABLE `reconciliations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `reconciliation_type` ENUM('bank','provider','savings','loans','susu','cash','agent','fixed_deposit') NOT NULL,
  `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `gl_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `as_of_date` DATE NOT NULL,
  `ledger_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `external_balance` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `difference` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('draft','submitted','approved','rejected') NOT NULL DEFAULT 'draft',
  `prepared_by` BIGINT UNSIGNED NOT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `notes` TEXT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_reconciliations_tenant_row` (`tenant_id`,`id`),
  KEY `ix_reconciliations_reconciliation_type_as_of_date` (`tenant_id`,`reconciliation_type`,`as_of_date`),
  CONSTRAINT `fk_reconciliations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliations_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliations_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliations_prepared_by` FOREIGN KEY (`tenant_id`,`prepared_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliations_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_reconciliations_diff` CHECK (difference = external_balance - ledger_balance)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Bank, provider and sub-ledger reconciliations';

CREATE TABLE `reconciliation_items` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `reconciliation_id` BIGINT UNSIGNED NOT NULL,
  `bank_statement_line_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `journal_line_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `item_type` ENUM('matched','missing_in_ledger','missing_in_external','amount_difference') NOT NULL DEFAULT 'matched',
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `explanation` VARCHAR(500) NULL DEFAULT NULL,
  `resolved_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_reconciliation_items_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_reconciliation_items_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliation_items_reconciliation_id` FOREIGN KEY (`tenant_id`,`reconciliation_id`) REFERENCES `reconciliations` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliation_items_bank_statement_line_id` FOREIGN KEY (`tenant_id`,`bank_statement_line_id`) REFERENCES `bank_statement_lines` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_reconciliation_items_journal_line_id` FOREIGN KEY (`tenant_id`,`journal_line_id`) REFERENCES `journal_lines` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Matched items and differences';

CREATE TABLE `expense_categories` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `code` VARCHAR(30) NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_expense_categories_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_expense_categories_code` (`tenant_id`,`code`),
  CONSTRAINT `fk_expense_categories_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expense_categories_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Expense types';

CREATE TABLE `vendors` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(190) NOT NULL,
  `contact_person` VARCHAR(150) NULL DEFAULT NULL,
  `phone` VARCHAR(20) NULL DEFAULT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `tax_number` VARCHAR(60) NULL DEFAULT NULL,
  `payment_details_encrypted` TEXT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_vendors_tenant_row` (`tenant_id`,`id`),
  KEY `ix_vendors_name` (`tenant_id`,`name`),
  CONSTRAINT `fk_vendors_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Suppliers';

CREATE TABLE `recurring_expenses` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `expense_category_id` BIGINT UNSIGNED NOT NULL,
  `vendor_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `description` VARCHAR(255) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `currency` CHAR(3) NOT NULL,
  `frequency` ENUM('monthly','weekly','quarterly','annual') NOT NULL DEFAULT 'monthly',
  `next_due_on` DATE NOT NULL,
  `ends_on` DATE NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_recurring_expenses_tenant_row` (`tenant_id`,`id`),
  KEY `ix_recurring_expenses_next_due_on_is_active` (`tenant_id`,`next_due_on`,`is_active`),
  CONSTRAINT `fk_recurring_expenses_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_recurring_expenses_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_recurring_expenses_expense_category_id` FOREIGN KEY (`tenant_id`,`expense_category_id`) REFERENCES `expense_categories` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_recurring_expenses_vendor_id` FOREIGN KEY (`tenant_id`,`vendor_id`) REFERENCES `vendors` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_recurring_expenses_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_recurring_expenses_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Recurring expense templates';

CREATE TABLE `expenses` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `expense_category_id` BIGINT UNSIGNED NOT NULL,
  `vendor_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `recurring_expense_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `description` VARCHAR(255) NOT NULL,
  `tax_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `payment_method` ENUM('cash','bank','mobile_money','payable') NOT NULL DEFAULT 'cash',
  `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `receipt_path` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_expenses_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_expenses_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_expenses_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_expenses_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_expenses_expense_category_id_txn_date` (`tenant_id`,`expense_category_id`,`txn_date`),
  CONSTRAINT `fk_expenses_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `expenses` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_expense_category_id` FOREIGN KEY (`tenant_id`,`expense_category_id`) REFERENCES `expense_categories` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_vendor_id` FOREIGN KEY (`tenant_id`,`vendor_id`) REFERENCES `vendors` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_recurring_expense_id` FOREIGN KEY (`tenant_id`,`recurring_expense_id`) REFERENCES `recurring_expenses` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_expenses_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_expenses_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_expenses_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_expenses_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Expense requests, approval and payment';

CREATE TABLE `other_income` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `description` VARCHAR(255) NOT NULL,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `payer_name` VARCHAR(190) NULL DEFAULT NULL,
  `payment_method` ENUM('cash','bank','mobile_money') NOT NULL DEFAULT 'cash',
  `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_other_income_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_other_income_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_other_income_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_other_income_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  CONSTRAINT `fk_other_income_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `other_income` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_other_income_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_other_income_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_other_income_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_other_income_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Income outside customer products';

CREATE TABLE `budgets` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(150) NOT NULL,
  `start_date` DATE NOT NULL,
  `end_date` DATE NOT NULL,
  `status` ENUM('draft','approved','closed') NOT NULL DEFAULT 'draft',
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_budgets_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_budgets_name` (`tenant_id`,`name`),
  CONSTRAINT `fk_budgets_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_budgets_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_budgets_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_budgets_dates` CHECK (end_date >= start_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Budget headers';

CREATE TABLE `budget_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `budget_id` BIGINT UNSIGNED NOT NULL,
  `gl_account_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `month_start` DATE NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_budget_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_budget_lines_budget_id_gl_account_id_branch_id_m_1f7c6b4a` (`tenant_id`,`budget_id`,`gl_account_id`,`branch_id`,`month_start`),
  CONSTRAINT `fk_budget_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_budget_lines_budget_id` FOREIGN KEY (`tenant_id`,`budget_id`) REFERENCES `budgets` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_budget_lines_gl_account_id` FOREIGN KEY (`tenant_id`,`gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_budget_lines_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Budget amounts by account, branch and month';

CREATE TABLE `fixed_deposits` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `deposit_number` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `fixed_deposit_product_id` BIGINT UNSIGNED NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `principal` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_rate` DECIMAL(9,6) NOT NULL DEFAULT 0,
  `term_days` INT UNSIGNED NOT NULL DEFAULT 1,
  `terms_snapshot` JSON NOT NULL,
  `start_date` DATE NOT NULL,
  `maturity_date` DATE NOT NULL,
  `expected_interest` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `accrued_interest` DECIMAL(24,10) NOT NULL DEFAULT 0,
  `maturity_instruction` ENUM('payout','renew_principal','renew_all') NOT NULL DEFAULT 'payout',
  `payout_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `status` ENUM('pending','active','matured','paid_out','renewed','broken','cancelled') NOT NULL DEFAULT 'pending',
  `renewed_from_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `closed_on` DATE NULL DEFAULT NULL,
  `opened_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fixed_deposits_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fixed_deposits_deposit_number` (`tenant_id`,`deposit_number`),
  KEY `ix_fixed_deposits_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  KEY `ix_fixed_deposits_status_maturity_date` (`tenant_id`,`status`,`maturity_date`),
  CONSTRAINT `fk_fixed_deposits_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_fixed_deposit_product_id` FOREIGN KEY (`tenant_id`,`fixed_deposit_product_id`) REFERENCES `fixed_deposit_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_payout_account_id` FOREIGN KEY (`tenant_id`,`payout_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_renewed_from_id` FOREIGN KEY (`tenant_id`,`renewed_from_id`) REFERENCES `fixed_deposits` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposits_opened_by` FOREIGN KEY (`tenant_id`,`opened_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fixed_deposits_principal` CHECK (principal > 0 AND term_days > 0 AND maturity_date > start_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Fixed deposits, maturity and instructions';

CREATE TABLE `fixed_deposit_events` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `fixed_deposit_id` BIGINT UNSIGNED NOT NULL,
  `event_type` ENUM('opening','interest_accrual','maturity_payout','renewal','early_withdrawal') NOT NULL,
  `principal_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `interest_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `penalty_amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `accrual_date` DATE NULL DEFAULT NULL,
  `accrual_key` DATE GENERATED ALWAYS AS (CASE WHEN event_type = 'interest_accrual' AND reversal_of_id IS NULL AND status <> 'reversed' THEN accrual_date ELSE NULL END) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fixed_deposit_events_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fixed_deposit_events_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_fixed_deposit_events_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_fixed_deposit_events_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  UNIQUE KEY `uq_fixed_deposit_events_fixed_deposit_id_accrual_key` (`tenant_id`,`fixed_deposit_id`,`accrual_key`),
  KEY `ix_fixed_deposit_events_fixed_deposit_id_txn_date` (`tenant_id`,`fixed_deposit_id`,`txn_date`),
  CONSTRAINT `fk_fixed_deposit_events_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `fixed_deposit_events` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fixed_deposit_events_fixed_deposit_id` FOREIGN KEY (`tenant_id`,`fixed_deposit_id`) REFERENCES `fixed_deposits` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fixed_deposit_events_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_fixed_deposit_events_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_fixed_deposit_events_amount` CHECK (amount > 0),
  CONSTRAINT `ck_fixed_deposit_events_accrual` CHECK (event_type <> 'interest_accrual' OR accrual_date IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Fixed deposit opening, accrual, payout, renewal and early withdrawal';

-- --------------------------------------------------------------------
-- INTEGRATIONS AND COMMUNICATION
-- --------------------------------------------------------------------

CREATE TABLE `payment_providers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `category` ENUM('mobile_money','card_gateway','bank','sms','email','ussd') NOT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_payment_providers_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Supported provider catalogue';

CREATE TABLE `tenant_integrations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `provider_id` BIGINT UNSIGNED NOT NULL,
  `label` VARCHAR(100) NOT NULL,
  `environment` ENUM('sandbox','live') NOT NULL DEFAULT 'sandbox',
  `merchant_id` VARCHAR(120) NULL DEFAULT NULL,
  `credentials_encrypted` TEXT NULL,
  `credentials_hint` VARCHAR(20) NULL DEFAULT NULL,
  `webhook_key_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL DEFAULT NULL,
  `settings` JSON NULL,
  `settlement_gl_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 0,
  `last_tested_at` DATETIME NULL DEFAULT NULL,
  `last_test_result` VARCHAR(255) NULL DEFAULT NULL,
  `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tenant_integrations_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_tenant_integrations_provider_id_environment_label` (`tenant_id`,`provider_id`,`environment`,`label`),
  UNIQUE KEY `uq_tenant_integrations_webhook_key_hash` (`webhook_key_hash`),
  CONSTRAINT `fk_tenant_integrations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tenant_integrations_provider_id` FOREIGN KEY (`provider_id`) REFERENCES `payment_providers` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tenant_integrations_settlement_gl_account_id` FOREIGN KEY (`tenant_id`,`settlement_gl_account_id`) REFERENCES `gl_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_tenant_integrations_updated_by` FOREIGN KEY (`tenant_id`,`updated_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tenant provider settings with encrypted credentials';

CREATE TABLE `payment_transactions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `integration_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(60) NOT NULL,
  `provider_reference` VARCHAR(120) NULL DEFAULT NULL,
  `direction` ENUM('collection','payout') NOT NULL,
  `purpose` ENUM('savings_deposit','savings_withdrawal','loan_disbursement','loan_repayment','susu_collection','fixed_deposit') NOT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `savings_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `payer_account` VARCHAR(60) NULL DEFAULT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `provider_fee` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending','successful','failed','expired','reversed','disputed') NOT NULL DEFAULT 'initiated',
  `verified_at` DATETIME NULL DEFAULT NULL,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `next_check_at` DATETIME NULL DEFAULT NULL,
  `check_count` INT UNSIGNED NOT NULL DEFAULT 0,
  `failure_reason` VARCHAR(255) NULL DEFAULT NULL,
  `initiated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_payment_transactions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_payment_transactions_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_payment_transactions_integration_id_provider_reference` (`tenant_id`,`integration_id`,`provider_reference`),
  KEY `ix_payment_transactions_status_next_check_at` (`tenant_id`,`status`,`next_check_at`),
  CONSTRAINT `fk_payment_transactions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_integration_id` FOREIGN KEY (`tenant_id`,`integration_id`) REFERENCES `tenant_integrations` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_savings_account_id` FOREIGN KEY (`tenant_id`,`savings_account_id`) REFERENCES `savings_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_loan_id` FOREIGN KEY (`tenant_id`,`loan_id`) REFERENCES `loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_transactions_initiated_by` FOREIGN KEY (`tenant_id`,`initiated_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_payment_transactions_amount` CHECK (amount > 0),
  CONSTRAINT `ck_payment_transactions_verified` CHECK (posted_at IS NULL OR (verified_at IS NOT NULL AND journal_entry_id IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Provider payments and verified status';

CREATE TABLE `payment_status_history` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `payment_transaction_id` BIGINT UNSIGNED NOT NULL,
  `old_status` VARCHAR(20) NULL DEFAULT NULL,
  `new_status` VARCHAR(20) NOT NULL,
  `source` ENUM('webhook','status_check','manual','system') NOT NULL,
  `provider_response` JSON NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_payment_status_history_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_payment_status_history_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_payment_status_history_payment_transaction_id` FOREIGN KEY (`tenant_id`,`payment_transaction_id`) REFERENCES `payment_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Every provider status change';

CREATE TABLE `webhook_events` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `provider_id` BIGINT UNSIGNED NOT NULL,
  `tenant_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `integration_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `event_key` VARCHAR(150) NOT NULL,
  `signature_valid` TINYINT(1) NOT NULL DEFAULT 0,
  `payload` MEDIUMTEXT NOT NULL,
  `headers` JSON NULL,
  `ip_address` VARCHAR(45) NULL DEFAULT NULL,
  `status` ENUM('received','processed','ignored','rejected','failed') NOT NULL DEFAULT 'received',
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `error_message` VARCHAR(500) NULL DEFAULT NULL,
  `processed_at` DATETIME NULL DEFAULT NULL,
  `verified_event_key` VARCHAR(150) GENERATED ALWAYS AS (CASE WHEN signature_valid = 1 THEN event_key ELSE NULL END) STORED,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_webhook_events_provider_id_integration_id_verifi_012836a1` (`provider_id`,`integration_id`,`verified_event_key`),
  KEY `ix_webhook_events_status_created_at` (`status`,`created_at`),
  CONSTRAINT `fk_webhook_events_provider_id` FOREIGN KEY (`provider_id`) REFERENCES `payment_providers` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_webhook_events_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_webhook_events_integration_id` FOREIGN KEY (`integration_id`) REFERENCES `tenant_integrations` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Received provider callbacks';

CREATE TABLE `ussd_sessions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `integration_id` BIGINT UNSIGNED NOT NULL,
  `provider_session_id` VARCHAR(120) NOT NULL,
  `msisdn` VARCHAR(20) NOT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `menu_state` VARCHAR(80) NULL DEFAULT NULL,
  `session_data` JSON NULL,
  `status` ENUM('active','completed','expired') NOT NULL DEFAULT 'active',
  `expires_at` DATETIME NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ussd_sessions_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_ussd_sessions_integration_id_provider_session_id` (`tenant_id`,`integration_id`,`provider_session_id`),
  KEY `ix_ussd_sessions_msisdn_created_at` (`tenant_id`,`msisdn`,`created_at`),
  CONSTRAINT `fk_ussd_sessions_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_ussd_sessions_integration_id` FOREIGN KEY (`tenant_id`,`integration_id`) REFERENCES `tenant_integrations` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_ussd_sessions_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='USSD session state';

CREATE TABLE `message_templates` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `event_code` VARCHAR(80) NOT NULL,
  `channel` ENUM('sms','email') NOT NULL,
  `locale` VARCHAR(20) NOT NULL,
  `subject` VARCHAR(190) NULL DEFAULT NULL,
  `body` TEXT NOT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_message_templates_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_message_templates_event_code_channel_locale` (`tenant_id`,`event_code`,`channel`,`locale`),
  CONSTRAINT `fk_message_templates_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='SMS and email templates';

CREATE TABLE `message_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `integration_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `template_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `customer_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `channel` ENUM('sms','email') NOT NULL,
  `recipient` VARCHAR(190) NOT NULL,
  `subject` VARCHAR(190) NULL DEFAULT NULL,
  `body` TEXT NOT NULL,
  `status` ENUM('queued','sending','sent','delivered','failed','suppressed') NOT NULL DEFAULT 'queued',
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `next_attempt_at` DATETIME NULL DEFAULT NULL,
  `provider_message_id` VARCHAR(120) NULL DEFAULT NULL,
  `provider_response` VARCHAR(500) NULL DEFAULT NULL,
  `sent_at` DATETIME NULL DEFAULT NULL,
  `dedupe_key` VARCHAR(120) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_message_logs_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_message_logs_dedupe_key` (`tenant_id`,`dedupe_key`),
  KEY `ix_message_logs_status_next_attempt_at` (`tenant_id`,`status`,`next_attempt_at`),
  CONSTRAINT `fk_message_logs_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_message_logs_integration_id` FOREIGN KEY (`tenant_id`,`integration_id`) REFERENCES `tenant_integrations` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_message_logs_template_id` FOREIGN KEY (`tenant_id`,`template_id`) REFERENCES `message_templates` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_message_logs_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_message_logs_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Message queue, delivery result and retries';

CREATE TABLE `notifications` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `customer_portal_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `title` VARCHAR(190) NOT NULL,
  `body` VARCHAR(500) NOT NULL,
  `link` VARCHAR(255) NULL DEFAULT NULL,
  `read_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_notifications_tenant_row` (`tenant_id`,`id`),
  KEY `ix_notifications_user_id_read_at` (`tenant_id`,`user_id`,`read_at`),
  KEY `ix_notifications_customer_portal_user_id_read_at` (`tenant_id`,`customer_portal_user_id`,`read_at`),
  CONSTRAINT `fk_notifications_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_notifications_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_notifications_customer_portal_user_id` FOREIGN KEY (`tenant_id`,`customer_portal_user_id`) REFERENCES `customer_portal_users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_notifications_recipient` CHECK ((user_id IS NULL) <> (customer_portal_user_id IS NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='In-app notices';

CREATE TABLE `export_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `customer_portal_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `report_code` VARCHAR(80) NOT NULL,
  `format` VARCHAR(20) NOT NULL,
  `filters` JSON NULL,
  `row_count` INT UNSIGNED NOT NULL DEFAULT 0,
  `ip_address` VARCHAR(45) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_export_logs_tenant_row` (`tenant_id`,`id`),
  CONSTRAINT `fk_export_logs_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_export_logs_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_export_logs_customer_portal_user_id` FOREIGN KEY (`tenant_id`,`customer_portal_user_id`) REFERENCES `customer_portal_users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Who exported what, and when';

-- --------------------------------------------------------------------
-- FOREIGN KEYS THAT REFER TO LATER TABLES
-- --------------------------------------------------------------------

ALTER TABLE `tenant_parameters`
  ADD CONSTRAINT `fk_tenant_parameters_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT;

ALTER TABLE `branches`
  ADD CONSTRAINT `fk_branches_manager_user_id` FOREIGN KEY (`tenant_id`,`manager_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT;

-- --------------------------------------------------------------------
-- TRIGGERS: FINANCIAL AND APPROVAL CONTROLS
-- --------------------------------------------------------------------

DELIMITER $$

CREATE TRIGGER trg_subscription_payments_bu BEFORE UPDATE ON `subscription_payments` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: subscription_payments is append-only';
END$$

CREATE TRIGGER trg_subscription_payments_bd BEFORE DELETE ON `subscription_payments` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: subscription_payments is append-only';
END$$

CREATE TRIGGER trg_approval_decisions_bu BEFORE UPDATE ON `approval_decisions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: approval_decisions is append-only';
END$$

CREATE TRIGGER trg_approval_decisions_bd BEFORE DELETE ON `approval_decisions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: approval_decisions is append-only';
END$$

CREATE TRIGGER trg_audit_logs_bu BEFORE UPDATE ON `audit_logs` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: audit_logs is append-only';
END$$

CREATE TRIGGER trg_audit_logs_bd BEFORE DELETE ON `audit_logs` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: audit_logs is append-only';
END$$

CREATE TRIGGER trg_balance_checks_bu BEFORE UPDATE ON `balance_checks` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: balance_checks is append-only';
END$$

CREATE TRIGGER trg_balance_checks_bd BEFORE DELETE ON `balance_checks` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: balance_checks is append-only';
END$$

CREATE TRIGGER trg_deposit_reconciliations_bu BEFORE UPDATE ON `deposit_reconciliations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: deposit_reconciliations is append-only';
END$$

CREATE TRIGGER trg_deposit_reconciliations_bd BEFORE DELETE ON `deposit_reconciliations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: deposit_reconciliations is append-only';
END$$

CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  IF OLD.status <> 'waiting' OR NEW.status NOT IN ('received','refused','cancelled') OR NOT (OLD.`id` <=> NEW.`id`
      AND OLD.`tenant_id` <=> NEW.`tenant_id`
      AND OLD.`branch_id` <=> NEW.`branch_id`
      AND OLD.`user_id` <=> NEW.`user_id`
      AND OLD.`business_date` <=> NEW.`business_date`
      AND OLD.`currency` <=> NEW.`currency`
      AND OLD.`amount` <=> NEW.`amount`
      AND OLD.`gf_amount` <=> NEW.`gf_amount`
      AND OLD.`loan_amount` <=> NEW.`loan_amount`
      AND OLD.`fee_amount` <=> NEW.`fee_amount`
      AND OLD.`shortage` <=> NEW.`shortage`
      AND OLD.`bank_reference` <=> NEW.`bank_reference`
      AND OLD.`note` <=> NEW.`note`
      AND OLD.`created_by` <=> NEW.`created_by`
      AND OLD.`created_at` <=> NEW.`created_at`
      AND OLD.`reference` <=> NEW.`reference`
      AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
      AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
      AND OLD.`slip_path` <=> NEW.`slip_path`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank deposit can only be received, refused or cancelled once';
  END IF;
  IF NEW.status = 'received' AND NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a received bank deposit needs a posted journal';
  END IF;
END$$

CREATE TRIGGER trg_cashier_bankings_bd BEFORE DELETE ON `cashier_bankings` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cashier_bankings is append-only';
END$$

CREATE TRIGGER trg_customer_kyc_reviews_bu BEFORE UPDATE ON `customer_kyc_reviews` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: customer_kyc_reviews is append-only';
END$$

CREATE TRIGGER trg_customer_kyc_reviews_bd BEFORE DELETE ON `customer_kyc_reviews` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: customer_kyc_reviews is append-only';
END$$

CREATE TRIGGER trg_customer_consents_bu BEFORE UPDATE ON `customer_consents` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: customer_consents is append-only';
END$$

CREATE TRIGGER trg_customer_consents_bd BEFORE DELETE ON `customer_consents` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: customer_consents is append-only';
END$$

CREATE TRIGGER trg_cash_transfers_bi BEFORE INSERT ON `cash_transfers` FOR EACH ROW
BEGIN
  IF NEW.status NOT IN ('pending_approval','posted') OR (NEW.status = 'posted' AND NEW.reversal_of_id IS NULL) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a cash transfer starts as a request';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM `cash_transfers` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_cash_transfers_bu BEFORE UPDATE ON `cash_transfers` FOR EACH ROW
BEGIN
  IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`created_at` <=> NEW.`created_at`
        AND OLD.`from_cash_account_id` <=> NEW.`from_cash_account_id`
        AND OLD.`to_cash_account_id` <=> NEW.`to_cash_account_id`
        AND OLD.`from_bank_account_id` <=> NEW.`from_bank_account_id`
        AND OLD.`to_bank_account_id` <=> NEW.`to_bank_account_id`
        AND OLD.`transfer_type` <=> NEW.`transfer_type`
        AND CAST(OLD.`purpose` AS BINARY) <=> CAST(NEW.`purpose` AS BINARY)
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: the amount, places and purpose of a cash transfer cannot be changed';
  END IF;
  IF OLD.status IN ('posted','reversed','cancelled','rejected','failed') THEN
    IF NOT (OLD.`txn_date` <=> NEW.`txn_date`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`received_by` <=> NEW.`received_by`
        AND OLD.`received_at` <=> NEW.`received_at`
        AND CAST(OLD.`carrier` AS BINARY) <=> CAST(NEW.`carrier` AS BINARY)
        AND OLD.`dispatched_by` <=> NEW.`dispatched_by`
        AND OLD.`dispatched_at` <=> NEW.`dispatched_at`
        AND CAST(OLD.`bank_reference` AS BINARY) <=> CAST(NEW.`bank_reference` AS BINARY)
        AND OLD.`bank_date` <=> NEW.`bank_date`
        AND CAST(OLD.`slip_path` AS BINARY) <=> CAST(NEW.`slip_path` AS BINARY)
        AND CAST(OLD.`slip_name` AS BINARY) <=> CAST(NEW.`slip_name` AS BINARY)
        AND CAST(OLD.`slip_sha256` AS BINARY) <=> CAST(NEW.`slip_sha256` AS BINARY)
        AND OLD.`slip_by` <=> NEW.`slip_by`
        AND OLD.`closed_by` <=> NEW.`closed_by`
        AND OLD.`closed_at` <=> NEW.`closed_at`
        AND CAST(OLD.`closed_reason` AS BINARY) <=> CAST(NEW.`closed_reason` AS BINARY)) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: finished cash transfers cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `cash_transfers` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSEIF NEW.status <> OLD.status THEN
    IF NOT ((OLD.status = 'pending_approval' AND NEW.status IN ('approved','rejected','cancelled'))
        OR (OLD.status = 'approved' AND NEW.status IN ('dispatched','cancelled'))
        OR (OLD.status = 'dispatched' AND NEW.status IN ('posted','cancelled'))) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a cash transfer cannot skip a step';
    END IF;
    IF NEW.status = 'approved' AND (NEW.approved_by IS NULL OR NEW.approved_by <=> NEW.created_by) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must approve a cash transfer';
    END IF;
    IF NEW.status = 'dispatched' AND (NEW.dispatched_by IS NULL OR NEW.dispatched_at IS NULL) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: say who sent the cash';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.received_by IS NULL OR NEW.received_by <=> NEW.dispatched_by OR NEW.received_by <=> NEW.slip_by THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must receive the cash';
      END IF;
      IF NEW.transfer_type IN ('bank_deposit','bank_withdrawal') AND (NEW.bank_reference IS NULL OR NEW.bank_date IS NULL OR NEW.slip_path IS NULL) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank movement needs its bank slip';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_cash_transfers_bd BEFORE DELETE ON `cash_transfers` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_cash_counts_bu BEFORE UPDATE ON `cash_counts` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_counts is append-only';
END$$

CREATE TRIGGER trg_cash_counts_bd BEFORE DELETE ON `cash_counts` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_counts is append-only';
END$$

CREATE TRIGGER trg_cash_count_lines_bu BEFORE UPDATE ON `cash_count_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_count_lines is append-only';
END$$

CREATE TRIGGER trg_cash_count_lines_bd BEFORE DELETE ON `cash_count_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_count_lines is append-only';
END$$

CREATE TRIGGER trg_cash_case_notes_bu BEFORE UPDATE ON `cash_case_notes` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_case_notes is append-only';
END$$

CREATE TRIGGER trg_cash_case_notes_bd BEFORE DELETE ON `cash_case_notes` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_case_notes is append-only';
END$$

CREATE TRIGGER trg_cash_cases_bu BEFORE UPDATE ON `cash_cases` FOR EACH ROW
BEGIN
  IF OLD.status = 'resolved' OR NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`cash_count_id` <=> NEW.`cash_count_id`
        AND OLD.`business_date` <=> NEW.`business_date`
        AND OLD.`kind` <=> NEW.`kind`
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`staff_user_id` <=> NEW.`staff_user_id`
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`created_at` <=> NEW.`created_at`
        AND (OLD.journal_entry_id IS NULL OR OLD.journal_entry_id <=> NEW.journal_entry_id)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: what was found in a cash difference cannot be changed';
  END IF;
  IF NEW.status = 'resolved' AND (OLD.status <> 'proposed' OR NEW.decided_by <=> OLD.proposed_by OR NEW.decided_by <=> OLD.staff_user_id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must decide a cash difference';
  END IF;
END$$

CREATE TRIGGER trg_cash_cases_bd BEFORE DELETE ON `cash_cases` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash differences cannot be deleted';
END$$

CREATE TRIGGER trg_cash_transactions_bi BEFORE INSERT ON `cash_transactions` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `cash_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_cash_transactions_bu BEFORE UPDATE ON `cash_transactions` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`direction` <=> NEW.`direction`
        AND CAST(OLD.`txn_type` AS BINARY) <=> CAST(NEW.`txn_type` AS BINARY)
        AND OLD.`customer_id` <=> NEW.`customer_id`
        AND CAST(OLD.`source_type` AS BINARY) <=> CAST(NEW.`source_type` AS BINARY)
        AND CAST(OLD.`source_reference` AS BINARY) <=> CAST(NEW.`source_reference` AS BINARY)
        AND OLD.`balance_after` <=> NEW.`balance_after`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `cash_transactions` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `cash_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_cash_transactions_bd BEFORE DELETE ON `cash_transactions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_teller_exceptions_bu BEFORE UPDATE ON `teller_exceptions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: teller_exceptions is append-only';
END$$

CREATE TRIGGER trg_teller_exceptions_bd BEFORE DELETE ON `teller_exceptions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: teller_exceptions is append-only';
END$$

CREATE TRIGGER trg_savings_account_events_bu BEFORE UPDATE ON `savings_account_events` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: savings_account_events is append-only';
END$$

CREATE TRIGGER trg_savings_account_events_bd BEFORE DELETE ON `savings_account_events` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: savings_account_events is append-only';
END$$

CREATE TRIGGER trg_savings_transactions_bi BEFORE INSERT ON `savings_transactions` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `savings_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_savings_transactions_bu BEFORE UPDATE ON `savings_transactions` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`direction` <=> NEW.`direction`
        AND OLD.`txn_type` <=> NEW.`txn_type`
        AND OLD.`balance_after` <=> NEW.`balance_after`
        AND CAST(OLD.`transfer_group` AS BINARY) <=> CAST(NEW.`transfer_group` AS BINARY)
        AND OLD.`counterparty_account_id` <=> NEW.`counterparty_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`fee_definition_id` <=> NEW.`fee_definition_id`
        AND OLD.`interest_from` <=> NEW.`interest_from`
        AND OLD.`interest_to` <=> NEW.`interest_to`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `savings_transactions` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `savings_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_savings_transactions_bd BEFORE DELETE ON `savings_transactions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_savings_interest_accruals_bu BEFORE UPDATE ON `savings_interest_accruals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: savings_interest_accruals is append-only';
END$$

CREATE TRIGGER trg_savings_interest_accruals_bd BEFORE DELETE ON `savings_interest_accruals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: savings_interest_accruals is append-only';
END$$

CREATE TRIGGER trg_collector_remittances_bi BEFORE INSERT ON `collector_remittances` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `collector_remittances` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_collector_remittances_bu BEFORE UPDATE ON `collector_remittances` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`collector_user_id` <=> NEW.`collector_user_id`
        AND OLD.`from_cash_account_id` <=> NEW.`from_cash_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`expected_amount` <=> NEW.`expected_amount`
        AND OLD.`difference` <=> NEW.`difference`
        AND CAST(OLD.`difference_reason` AS BINARY) <=> CAST(NEW.`difference_reason` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `collector_remittances` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `collector_remittances` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_collector_remittances_bd BEFORE DELETE ON `collector_remittances` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_susu_collections_bi BEFORE INSERT ON `susu_collections` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `susu_collections` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_susu_collections_bu BEFORE UPDATE ON `susu_collections` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`susu_account_id` <=> NEW.`susu_account_id`
        AND OLD.`collector_user_id` <=> NEW.`collector_user_id`
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`remittance_id` <=> NEW.`remittance_id`
        AND CAST(OLD.`receipt_number` AS BINARY) <=> CAST(NEW.`receipt_number` AS BINARY)
        AND OLD.`cycle_no` <=> NEW.`cycle_no`
        AND OLD.`contributions_count` <=> NEW.`contributions_count`
        AND OLD.`balance_after` <=> NEW.`balance_after`
        AND CAST(OLD.`confirmation_method` AS BINARY) <=> CAST(NEW.`confirmation_method` AS BINARY)
        AND CAST(OLD.`device_id` AS BINARY) <=> CAST(NEW.`device_id` AS BINARY)
        AND CAST(OLD.`device_txn_id` AS BINARY) <=> CAST(NEW.`device_txn_id` AS BINARY)
        AND OLD.`captured_at` <=> NEW.`captured_at`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `susu_collections` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `susu_collections` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_susu_collections_bd BEFORE DELETE ON `susu_collections` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_susu_payouts_bi BEFORE INSERT ON `susu_payouts` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `susu_payouts` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_susu_payouts_bu BEFORE UPDATE ON `susu_payouts` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`susu_account_id` <=> NEW.`susu_account_id`
        AND OLD.`cycle_no` <=> NEW.`cycle_no`
        AND OLD.`gross_amount` <=> NEW.`gross_amount`
        AND OLD.`commission_amount` <=> NEW.`commission_amount`
        AND OLD.`payout_method` <=> NEW.`payout_method`
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `susu_payouts` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `susu_payouts` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_susu_payouts_bd BEFORE DELETE ON `susu_payouts` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_loan_approvals_bu BEFORE UPDATE ON `loan_approvals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_approvals is append-only';
END$$

CREATE TRIGGER trg_loan_approvals_bd BEFORE DELETE ON `loan_approvals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_approvals is append-only';
END$$

CREATE TRIGGER trg_loan_disbursements_bi BEFORE INSERT ON `loan_disbursements` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_disbursements` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_loan_disbursements_bu BEFORE UPDATE ON `loan_disbursements` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`loan_id` <=> NEW.`loan_id`
        AND OLD.`method` <=> NEW.`method`
        AND OLD.`fees_deducted` <=> NEW.`fees_deducted`
        AND OLD.`net_amount` <=> NEW.`net_amount`
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
        AND CAST(OLD.`bank_reference` AS BINARY) <=> CAST(NEW.`bank_reference` AS BINARY)
        AND OLD.`officer_user_id` <=> NEW.`officer_user_id`
        AND CAST(OLD.`received_by` AS BINARY) <=> CAST(NEW.`received_by` AS BINARY)
        AND CAST(OLD.`received_id` AS BINARY) <=> CAST(NEW.`received_id` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_disbursements` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_disbursements` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_disbursements_bd BEFORE DELETE ON `loan_disbursements` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_loan_repayments_bi BEFORE INSERT ON `loan_repayments` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_repayments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_loan_repayments_bu BEFORE UPDATE ON `loan_repayments` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`loan_id` <=> NEW.`loan_id`
        AND OLD.`repayment_type` <=> NEW.`repayment_type`
        AND OLD.`method` <=> NEW.`method`
        AND OLD.`principal_amount` <=> NEW.`principal_amount`
        AND OLD.`interest_amount` <=> NEW.`interest_amount`
        AND OLD.`fees_amount` <=> NEW.`fees_amount`
        AND OLD.`penalty_amount` <=> NEW.`penalty_amount`
        AND OLD.`overpayment_amount` <=> NEW.`overpayment_amount`
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_repayments` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_repayments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_repayments_bd BEFORE DELETE ON `loan_repayments` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_loan_repayment_allocations_bu BEFORE UPDATE ON `loan_repayment_allocations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_repayment_allocations is append-only';
END$$

CREATE TRIGGER trg_loan_repayment_allocations_bd BEFORE DELETE ON `loan_repayment_allocations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_repayment_allocations is append-only';
END$$

CREATE TRIGGER trg_loan_charges_bi BEFORE INSERT ON `loan_charges` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_charges` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_loan_charges_bu BEFORE UPDATE ON `loan_charges` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`loan_id` <=> NEW.`loan_id`
        AND OLD.`loan_schedule_item_id` <=> NEW.`loan_schedule_item_id`
        AND OLD.`charge_type` <=> NEW.`charge_type`
        AND OLD.`fee_definition_id` <=> NEW.`fee_definition_id`
        AND CAST(OLD.`calculation_basis` AS BINARY) <=> CAST(NEW.`calculation_basis` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_charges` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_charges` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_charges_bd BEFORE DELETE ON `loan_charges` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_loan_fee_payments_bi BEFORE INSERT ON `loan_fee_payments` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_loan_fee_payments_bu BEFORE UPDATE ON `loan_fee_payments` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`customer_id` <=> NEW.`customer_id`
        AND OLD.`method` <=> NEW.`method`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_fee_payments_bd BEFORE DELETE ON `loan_fee_payments` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_fund_transfers_bu BEFORE UPDATE ON `fund_transfers` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transfer of funds cannot be changed or deleted';
END$$

CREATE TRIGGER trg_fund_transfers_bd BEFORE DELETE ON `fund_transfers` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transfer of funds cannot be changed or deleted';
END$$

CREATE TRIGGER trg_loan_interest_accruals_bu BEFORE UPDATE ON `loan_interest_accruals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_interest_accruals is append-only';
END$$

CREATE TRIGGER trg_loan_interest_accruals_bd BEFORE DELETE ON `loan_interest_accruals` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_interest_accruals is append-only';
END$$

CREATE TRIGGER trg_loan_write_offs_bi BEFORE INSERT ON `loan_write_offs` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_write_offs` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_loan_write_offs_bu BEFORE UPDATE ON `loan_write_offs` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`loan_id` <=> NEW.`loan_id`
        AND OLD.`principal_amount` <=> NEW.`principal_amount`
        AND OLD.`interest_amount` <=> NEW.`interest_amount`
        AND OLD.`fees_amount` <=> NEW.`fees_amount`
        AND OLD.`penalty_amount` <=> NEW.`penalty_amount`
        AND CAST(OLD.`justification` AS BINARY) <=> CAST(NEW.`justification` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_write_offs` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_write_offs` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_write_offs_bd BEFORE DELETE ON `loan_write_offs` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_loan_provisions_bu BEFORE UPDATE ON `loan_provisions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_provisions is append-only';
END$$

CREATE TRIGGER trg_loan_provisions_bd BEFORE DELETE ON `loan_provisions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: loan_provisions is append-only';
END$$

CREATE TRIGGER trg_agent_transactions_bi BEFORE INSERT ON `agent_transactions` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `agent_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_agent_transactions_bu BEFORE UPDATE ON `agent_transactions` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`agent_id` <=> NEW.`agent_id`
        AND OLD.`agent_wallet_id` <=> NEW.`agent_wallet_id`
        AND OLD.`txn_type` <=> NEW.`txn_type`
        AND OLD.`direction` <=> NEW.`direction`
        AND OLD.`customer_id` <=> NEW.`customer_id`
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`balance_after` <=> NEW.`balance_after`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `agent_transactions` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `agent_transactions` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_agent_transactions_bd BEFORE DELETE ON `agent_transactions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_agent_settlements_bi BEFORE INSERT ON `agent_settlements` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `agent_settlements` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_agent_settlements_bu BEFORE UPDATE ON `agent_settlements` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`agent_id` <=> NEW.`agent_id`
        AND OLD.`period_from` <=> NEW.`period_from`
        AND OLD.`period_to` <=> NEW.`period_to`
        AND OLD.`settlement_type` <=> NEW.`settlement_type`
        AND OLD.`commission_total` <=> NEW.`commission_total`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `agent_settlements` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `agent_settlements` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_agent_settlements_bd BEFORE DELETE ON `agent_settlements` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_agent_commissions_bu BEFORE UPDATE ON `agent_commissions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: agent_commissions is append-only';
END$$

CREATE TRIGGER trg_agent_commissions_bd BEFORE DELETE ON `agent_commissions` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: agent_commissions is append-only';
END$$

CREATE TRIGGER trg_expenses_bi BEFORE INSERT ON `expenses` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `expenses` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_expenses_bu BEFORE UPDATE ON `expenses` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`expense_category_id` <=> NEW.`expense_category_id`
        AND OLD.`vendor_id` <=> NEW.`vendor_id`
        AND OLD.`recurring_expense_id` <=> NEW.`recurring_expense_id`
        AND CAST(OLD.`description` AS BINARY) <=> CAST(NEW.`description` AS BINARY)
        AND OLD.`tax_amount` <=> NEW.`tax_amount`
        AND OLD.`payment_method` <=> NEW.`payment_method`
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
        AND CAST(OLD.`receipt_path` AS BINARY) <=> CAST(NEW.`receipt_path` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `expenses` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `expenses` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_expenses_bd BEFORE DELETE ON `expenses` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_other_income_bi BEFORE INSERT ON `other_income` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `other_income` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_other_income_bu BEFORE UPDATE ON `other_income` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND CAST(OLD.`description` AS BINARY) <=> CAST(NEW.`description` AS BINARY)
        AND OLD.`gl_account_id` <=> NEW.`gl_account_id`
        AND CAST(OLD.`payer_name` AS BINARY) <=> CAST(NEW.`payer_name` AS BINARY)
        AND OLD.`payment_method` <=> NEW.`payment_method`
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `other_income` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `other_income` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_other_income_bd BEFORE DELETE ON `other_income` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_fixed_deposit_events_bi BEFORE INSERT ON `fixed_deposit_events` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `fixed_deposit_events` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_fixed_deposit_events_bu BEFORE UPDATE ON `fixed_deposit_events` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`fixed_deposit_id` <=> NEW.`fixed_deposit_id`
        AND OLD.`event_type` <=> NEW.`event_type`
        AND OLD.`principal_amount` <=> NEW.`principal_amount`
        AND OLD.`interest_amount` <=> NEW.`interest_amount`
        AND OLD.`penalty_amount` <=> NEW.`penalty_amount`
        AND OLD.`accrual_date` <=> NEW.`accrual_date`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `fixed_deposit_events` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `fixed_deposit_events` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_fixed_deposit_events_bd BEFORE DELETE ON `fixed_deposit_events` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END$$

CREATE TRIGGER trg_payment_status_history_bu BEFORE UPDATE ON `payment_status_history` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: payment_status_history is append-only';
END$$

CREATE TRIGGER trg_payment_status_history_bd BEFORE DELETE ON `payment_status_history` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: payment_status_history is append-only';
END$$

CREATE TRIGGER trg_export_logs_bu BEFORE UPDATE ON `export_logs` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: export_logs is append-only';
END$$

CREATE TRIGGER trg_export_logs_bd BEFORE DELETE ON `export_logs` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: export_logs is append-only';
END$$

-- Journals: created unposted, posted only when balanced, then locked forever.
CREATE TRIGGER trg_journal_entries_bi BEFORE INSERT ON journal_entries FOR EACH ROW
BEGIN
  IF NEW.status NOT IN ('draft','pending_approval') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journals must be created unposted';
  END IF;
END$$

CREATE TRIGGER trg_journal_entries_bu BEFORE UPDATE ON journal_entries FOR EACH ROW
BEGIN
  DECLARE v_count INT DEFAULT 0;
  DECLARE v_debit, v_credit DECIMAL(19,4) DEFAULT 0;
  DECLARE v_period VARCHAR(20);
  DECLARE v_start, v_end DATE;
  DECLARE v_allow INT DEFAULT 0;
  DECLARE v_max DECIMAL(19,4);
  IF OLD.status IN ('posted','cancelled') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted or cancelled journals cannot be changed';
  END IF;
  IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journal identity cannot be changed';
  END IF;
  IF NEW.status = 'posted' THEN
    SELECT COUNT(*), COALESCE(SUM(debit),0), COALESCE(SUM(credit),0) INTO v_count, v_debit, v_credit
      FROM journal_lines WHERE tenant_id = NEW.tenant_id AND journal_entry_id = NEW.id LOCK IN SHARE MODE;
    IF v_count < 2 OR v_debit <> v_credit OR v_debit <= 0 THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journal is not balanced';
    END IF;
    IF EXISTS (SELECT 1 FROM journal_lines WHERE tenant_id = NEW.tenant_id AND journal_entry_id = NEW.id
               GROUP BY branch_id HAVING SUM(debit) <> SUM(credit)) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journal is not balanced within each branch';
    END IF;
    SELECT status, start_date, end_date INTO v_period, v_start, v_end
      FROM financial_periods WHERE tenant_id = NEW.tenant_id AND id = NEW.period_id LOCK IN SHARE MODE;
    IF NEW.entry_date < v_start OR NEW.entry_date > v_end THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journal date is outside its financial period';
    END IF;
    IF v_period = 'closed' OR (v_period = 'closing' AND NEW.entry_type NOT IN ('adjustment','closing')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial period is not open for this journal';
    END IF;
    IF NEW.entry_type IN ('manual','adjustment') THEN
      IF NEW.created_by IS NULL OR NEW.approved_by IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: manual journals need a maker and an approver';
      END IF;
      IF NEW.created_by = NEW.approved_by THEN
        SELECT COALESCE(MAX(allow_self_approval),0), MAX(self_approval_max) INTO v_allow, v_max
          FROM tenant_settings WHERE tenant_id = NEW.tenant_id;
        IF v_allow = 0 OR v_debit > v_max THEN
          SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: maker cannot approve this journal';
        END IF;
      END IF;
    END IF;
    IF NEW.entry_type = 'reversal' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id
                     AND status = 'posted' AND reversal_of_id IS NULL) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: only an original posted journal can be reversed';
      END IF;
      IF EXISTS (SELECT 1 FROM journal_lines WHERE tenant_id = NEW.tenant_id AND journal_entry_id IN (NEW.id, NEW.reversal_of_id)
                 GROUP BY branch_id, gl_account_id
                 HAVING SUM(CASE WHEN journal_entry_id = NEW.id THEN debit ELSE 0 END) <> SUM(CASE WHEN journal_entry_id = NEW.id THEN 0 ELSE credit END)
                     OR SUM(CASE WHEN journal_entry_id = NEW.id THEN credit ELSE 0 END) <> SUM(CASE WHEN journal_entry_id = NEW.id THEN 0 ELSE debit END)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal must mirror the original journal';
      END IF;
    END IF;
    SET NEW.total_debit = v_debit, NEW.total_credit = v_credit, NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END$$

CREATE TRIGGER trg_journal_entries_bd BEFORE DELETE ON journal_entries FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: journals cannot be deleted';
END$$

-- Journal lines: editable only while the journal is a draft.
CREATE TRIGGER trg_journal_lines_bi BEFORE INSERT ON journal_lines FOR EACH ROW
BEGIN
  DECLARE v_status VARCHAR(20);
  DECLARE v_ok INT DEFAULT 0;
  SELECT status INTO v_status FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id LOCK IN SHARE MODE;
  IF v_status IS NOT NULL AND v_status <> 'draft' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: lines can only be added to a draft journal';
  END IF;
  SELECT COUNT(*) INTO v_ok FROM gl_accounts WHERE tenant_id = NEW.tenant_id AND id = NEW.gl_account_id AND is_header = 0 AND is_active = 1;
  IF v_ok = 0 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: ledger account is missing, inactive or a header account';
  END IF;
END$$

CREATE TRIGGER trg_journal_lines_bu BEFORE UPDATE ON journal_lines FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: delete and re-enter draft journal lines instead of changing them';
END$$

CREATE TRIGGER trg_journal_lines_bd BEFORE DELETE ON journal_lines FOR EACH ROW
BEGIN
  DECLARE v_status VARCHAR(20);
  SELECT status INTO v_status FROM journal_entries WHERE tenant_id = OLD.tenant_id AND id = OLD.journal_entry_id LOCK IN SHARE MODE;
  IF v_status <> 'draft' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: lines of a submitted or posted journal cannot be deleted';
  END IF;
END$$

-- Accounts with history keep their type; financial periods cannot overlap.
CREATE TRIGGER trg_gl_accounts_bu BEFORE UPDATE ON gl_accounts FOR EACH ROW
BEGIN
  IF (NEW.account_type <> OLD.account_type OR NEW.normal_side <> OLD.normal_side OR NEW.is_header <> OLD.is_header)
     AND EXISTS (SELECT 1 FROM journal_lines WHERE tenant_id = OLD.tenant_id AND gl_account_id = OLD.id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: type of a used ledger account cannot be changed';
  END IF;
END$$

CREATE TRIGGER trg_financial_periods_bi BEFORE INSERT ON financial_periods FOR EACH ROW
BEGIN
  IF EXISTS (SELECT 1 FROM financial_periods WHERE tenant_id = NEW.tenant_id AND start_date <= NEW.end_date AND end_date >= NEW.start_date) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial periods cannot overlap';
  END IF;
END$$

CREATE TRIGGER trg_financial_periods_bu BEFORE UPDATE ON financial_periods FOR EACH ROW
BEGIN
  IF NEW.tenant_id <> OLD.tenant_id OR NEW.start_date <> OLD.start_date OR NEW.end_date <> OLD.end_date THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial period dates cannot be changed';
  END IF;
END$$

-- Maker-checker: nobody approves their own request unless the tenant allows it below a set amount.
CREATE TRIGGER trg_approval_decisions_bi BEFORE INSERT ON approval_decisions FOR EACH ROW
BEGIN
  DECLARE v_maker BIGINT UNSIGNED;
  DECLARE v_status VARCHAR(20);
  DECLARE v_amount, v_max DECIMAL(19,4);
  DECLARE v_allow INT DEFAULT 0;
  SELECT requested_by, status, amount INTO v_maker, v_status, v_amount
    FROM approval_requests WHERE tenant_id = NEW.tenant_id AND id = NEW.request_id FOR UPDATE;
  IF v_status <> 'pending' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: approval request is no longer pending';
  END IF;
  IF NEW.decision = 'approved' AND v_maker = NEW.decided_by THEN
    SELECT COALESCE(MAX(allow_self_approval),0), MAX(self_approval_max) INTO v_allow, v_max
      FROM tenant_settings WHERE tenant_id = NEW.tenant_id;
    IF NEW.is_self_exception = 0 OR v_allow = 0 OR v_amount IS NULL OR v_amount > v_max THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: maker cannot approve their own request';
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_loan_approvals_bi BEFORE INSERT ON loan_approvals FOR EACH ROW
BEGIN
  DECLARE v_maker BIGINT UNSIGNED;
  DECLARE v_amount, v_max DECIMAL(19,4);
  DECLARE v_allow INT DEFAULT 0;
  SELECT created_by, GREATEST(requested_amount, COALESCE(NEW.approved_amount,0)) INTO v_maker, v_amount
    FROM loan_applications WHERE tenant_id = NEW.tenant_id AND id = NEW.loan_application_id;
  IF NEW.decision = 'approved' AND v_maker = NEW.decided_by THEN
    SELECT COALESCE(MAX(allow_self_approval),0), MAX(self_approval_max) INTO v_allow, v_max
      FROM tenant_settings WHERE tenant_id = NEW.tenant_id;
    IF NEW.is_self_exception = 0 OR v_allow = 0 OR v_amount > v_max THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: maker cannot approve their own loan application';
    END IF;
  END IF;
END$$

-- Tills: a difference needs a matching authorised exception before closing.
CREATE TRIGGER trg_teller_sessions_bi BEFORE INSERT ON teller_sessions FOR EACH ROW
BEGIN
  IF NEW.status <> 'open' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: teller sessions must start open';
  END IF;
END$$

CREATE TRIGGER trg_teller_sessions_bu BEFORE UPDATE ON teller_sessions FOR EACH ROW
BEGIN
  IF OLD.status = 'closed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: closed teller sessions cannot be changed';
  END IF;
  IF NEW.status = 'closed' THEN
    IF NEW.expected_closing IS NULL OR NEW.counted_closing IS NULL OR NEW.difference IS NULL OR NEW.closed_by IS NULL THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash count is required before closing';
    END IF;
    IF NEW.expected_closing <> NEW.opening_balance + NEW.total_in - NEW.total_out THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: expected cash does not match session totals';
    END IF;
    IF NEW.difference <> 0 AND NOT EXISTS (
        SELECT 1 FROM teller_exceptions WHERE tenant_id = NEW.tenant_id AND teller_session_id = NEW.id
          AND amount = ABS(NEW.difference) AND exception_type = IF(NEW.difference < 0,'shortage','overage')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash difference needs an authorised exception';
    END IF;
  END IF;
END$$

CREATE TRIGGER trg_teller_sessions_bd BEFORE DELETE ON teller_sessions FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: teller sessions cannot be deleted';
END$$

DELIMITER ;

-- --------------------------------------------------------------------
-- BASELINE DATA
-- --------------------------------------------------------------------

INSERT INTO `permissions` (`code`,`module`,`action`,`scope`,`description`) VALUES
('platform_dashboard.view','platform_dashboard','view','platform','View: platform dashboard'),
('platform_tenants.view','platform_tenants','view','platform','View: platform tenants'),
('platform_tenants.create','platform_tenants','create','platform','Create: platform tenants'),
('platform_tenants.edit','platform_tenants','edit','platform','Edit: platform tenants'),
('platform_tenants.activate','platform_tenants','activate','platform','Activate: platform tenants'),
('platform_tenants.suspend','platform_tenants','suspend','platform','Suspend: platform tenants'),
('platform_tenants.archive','platform_tenants','archive','platform','Archive: platform tenants'),
('platform_plans.view','platform_plans','view','platform','View: platform plans'),
('platform_plans.create','platform_plans','create','platform','Create: platform plans'),
('platform_plans.edit','platform_plans','edit','platform','Edit: platform plans'),
('platform_subscriptions.view','platform_subscriptions','view','platform','View: platform subscriptions'),
('platform_subscriptions.create','platform_subscriptions','create','platform','Create: platform subscriptions'),
('platform_subscriptions.edit','platform_subscriptions','edit','platform','Edit: platform subscriptions'),
('platform_billing.view','platform_billing','view','platform','View: platform billing'),
('platform_billing.create','platform_billing','create','platform','Create: platform billing'),
('platform_billing.post','platform_billing','post','platform','Post: platform billing'),
('platform_billing.reverse','platform_billing','reverse','platform','Reverse: platform billing'),
('platform_billing.export','platform_billing','export','platform','Export: platform billing'),
('platform_admins.view','platform_admins','view','platform','View: platform admins'),
('platform_admins.create','platform_admins','create','platform','Create: platform admins'),
('platform_admins.edit','platform_admins','edit','platform','Edit: platform admins'),
('platform_admins.suspend','platform_admins','suspend','platform','Suspend: platform admins'),
('platform_announcements.view','platform_announcements','view','platform','View: platform announcements'),
('platform_announcements.create','platform_announcements','create','platform','Create: platform announcements'),
('platform_announcements.edit','platform_announcements','edit','platform','Edit: platform announcements'),
('platform_tickets.view','platform_tickets','view','platform','View: platform tickets'),
('platform_tickets.edit','platform_tickets','edit','platform','Edit: platform tickets'),
('platform_support_access.view','platform_support_access','view','platform','View: platform support access'),
('platform_support_access.request','platform_support_access','request','platform','Request: platform support access'),
('platform_settings.view','platform_settings','view','platform','View: platform settings'),
('platform_settings.edit','platform_settings','edit','platform','Edit: platform settings'),
('platform_audit.view','platform_audit','view','platform','View: platform audit'),
('platform_audit.export','platform_audit','export','platform','Export: platform audit'),
('platform_reports.view','platform_reports','view','platform','View: platform reports'),
('platform_reports.export','platform_reports','export','platform','Export: platform reports'),
('dashboard.view','dashboard','view','tenant','View: dashboard'),
('settings.view','settings','view','tenant','View: settings'),
('settings.edit','settings','edit','tenant','Edit: settings'),
('branches.view','branches','view','tenant','View: branches'),
('branches.create','branches','create','tenant','Create: branches'),
('branches.edit','branches','edit','tenant','Edit: branches'),
('staff.view','staff','view','tenant','View: staff'),
('staff.create','staff','create','tenant','Create: staff'),
('staff.edit','staff','edit','tenant','Edit: staff'),
('staff.suspend','staff','suspend','tenant','Suspend: staff'),
('roles.view','roles','view','tenant','View: roles'),
('roles.create','roles','create','tenant','Create: roles'),
('roles.edit','roles','edit','tenant','Edit: roles'),
('roles.assign','roles','assign','tenant','Assign: roles'),
('audit.view','audit','view','tenant','View: audit'),
('audit.export','audit','export','tenant','Export: audit'),
('approvals.view','approvals','view','tenant','View: approvals'),
('approvals.approve','approvals','approve','tenant','Approve: approvals'),
('support.view','support','view','tenant','View: support'),
('support.create','support','create','tenant','Create: support'),
('support_access.view','support_access','view','tenant','View: support access'),
('support_access.approve','support_access','approve','tenant','Approve: support access'),
('customers.view','customers','view','tenant','View: customers'),
('customers.create','customers','create','tenant','Create: customers'),
('customers.edit','customers','edit','tenant','Edit: customers'),
('customers.approve','customers','approve','tenant','Approve: customers'),
('customers.export','customers','export','tenant','Export: customers'),
('kyc.view','kyc','view','tenant','View: kyc'),
('kyc.upload','kyc','upload','tenant','Upload: kyc'),
('kyc.review','kyc','review','tenant','Review: kyc'),
('customer_notes.view','customer_notes','view','tenant','View: customer notes'),
('customer_notes.create','customer_notes','create','tenant','Create: customer notes'),
('areas.view','areas','view','tenant','View: areas'),
('areas.edit','areas','edit','tenant','Edit: areas'),
('deposit_checks.view','deposit_checks','view','tenant','View: deposit reconciliation'),
('deposit_checks.create','deposit_checks','create','tenant','Create: deposit reconciliation'),
('fund_transfers.create','fund_transfers','create','tenant','Move the money of a wrong entry to the right account after the day was closed'),
('savings_products.view','savings_products','view','tenant','View: savings products'),
('savings_products.create','savings_products','create','tenant','Create: savings products'),
('savings_products.edit','savings_products','edit','tenant','Edit: savings products'),
('savings_accounts.view','savings_accounts','view','tenant','View: savings accounts'),
('savings_accounts.create','savings_accounts','create','tenant','Create: savings accounts'),
('savings_accounts.edit','savings_accounts','edit','tenant','Edit: savings accounts'),
('savings_accounts.freeze','savings_accounts','freeze','tenant','Freeze: savings accounts'),
('savings_accounts.close','savings_accounts','close','tenant','Close: savings accounts'),
('savings_accounts.approve','savings_accounts','approve','tenant','Approve: savings accounts'),
('savings_accounts.export','savings_accounts','export','tenant','Export: savings accounts'),
('savings_transactions.view','savings_transactions','view','tenant','View: savings transactions'),
('savings_transactions.deposit','savings_transactions','deposit','tenant','Deposit: savings transactions'),
('savings_transactions.withdraw','savings_transactions','withdraw','tenant','Withdraw: savings transactions'),
('savings_transactions.transfer','savings_transactions','transfer','tenant','Transfer: savings transactions'),
('savings_transactions.charge','savings_transactions','charge','tenant','Charge: savings transactions'),
('savings_transactions.approve','savings_transactions','approve','tenant','Approve: savings transactions'),
('savings_transactions.reverse','savings_transactions','reverse','tenant','Reverse: savings transactions'),
('savings_transactions.export','savings_transactions','export','tenant','Export: savings transactions'),
('savings_interest.view','savings_interest','view','tenant','View: savings interest'),
('savings_interest.post','savings_interest','post','tenant','Post: savings interest'),
('susu_products.view','susu_products','view','tenant','View: susu products'),
('susu_products.create','susu_products','create','tenant','Create: susu products'),
('susu_products.edit','susu_products','edit','tenant','Edit: susu products'),
('susu_accounts.view','susu_accounts','view','tenant','View: susu accounts'),
('susu_accounts.create','susu_accounts','create','tenant','Create: susu accounts'),
('susu_accounts.edit','susu_accounts','edit','tenant','Edit: susu accounts'),
('susu_collections.view','susu_collections','view','tenant','View: susu collections'),
('susu_collections.create','susu_collections','create','tenant','Create: susu collections'),
('susu_collections.approve','susu_collections','approve','tenant','Approve: susu collections'),
('susu_collections.reverse','susu_collections','reverse','tenant','Reverse: susu collections'),
('susu_collections.export','susu_collections','export','tenant','Export: susu collections'),
('susu_payouts.view','susu_payouts','view','tenant','View: susu payouts'),
('susu_payouts.create','susu_payouts','create','tenant','Create: susu payouts'),
('susu_payouts.approve','susu_payouts','approve','tenant','Approve: susu payouts'),
('susu_payouts.reverse','susu_payouts','reverse','tenant','Reverse: susu payouts'),
('routes.view','routes','view','tenant','View: routes'),
('routes.create','routes','create','tenant','Create: routes'),
('routes.edit','routes','edit','tenant','Edit: routes'),
('remittances.view','remittances','view','tenant','View: remittances'),
('remittances.create','remittances','create','tenant','Create: remittances'),
('remittances.approve','remittances','approve','tenant','Approve: remittances'),
('remittances.reverse','remittances','reverse','tenant','Reverse: remittances'),
('loan_products.view','loan_products','view','tenant','View: loan products'),
('loan_products.create','loan_products','create','tenant','Create: loan products'),
('loan_products.edit','loan_products','edit','tenant','Edit: loan products'),
('loan_applications.view','loan_applications','view','tenant','View: loan applications'),
('loan_applications.create','loan_applications','create','tenant','Create: loan applications'),
('loan_applications.edit','loan_applications','edit','tenant','Edit: loan applications'),
('loan_applications.assess','loan_applications','assess','tenant','Assess: loan applications'),
('loan_applications.approve','loan_applications','approve','tenant','Approve: loan applications'),
('loan_applications.export','loan_applications','export','tenant','Export: loan applications'),
('loans.view','loans','view','tenant','View: loans'),
('loans.disburse','loans','disburse','tenant','Disburse: loans'),
('loans.repay','loans','repay','tenant','Repay: loans'),
('loans.charge','loans','charge','tenant','Charge: loans'),
('loans.restructure','loans','restructure','tenant','Restructure: loans'),
('loans.write_off','loans','write_off','tenant','Write off: loans'),
('loans.approve','loans','approve','tenant','Approve: loans'),
('loans.reverse','loans','reverse','tenant','Reverse: loans'),
('loans.export','loans','export','tenant','Export: loans'),
('loan_collateral.view','loan_collateral','view','tenant','View: loan collateral'),
('loan_collateral.create','loan_collateral','create','tenant','Create: loan collateral'),
('loan_collateral.edit','loan_collateral','edit','tenant','Edit: loan collateral'),
('loan_collateral.release','loan_collateral','release','tenant','Release: loan collateral'),
('loan_recovery.view','loan_recovery','view','tenant','View: loan recovery'),
('loan_recovery.create','loan_recovery','create','tenant','Create: loan recovery'),
('tellers.view','tellers','view','tenant','View: tellers'),
('tellers.create','tellers','create','tenant','Create: tellers'),
('tellers.edit','tellers','edit','tenant','Edit: tellers'),
('teller_sessions.view','teller_sessions','view','tenant','View: teller sessions'),
('teller_sessions.open','teller_sessions','open','tenant','Open: teller sessions'),
('teller_sessions.close','teller_sessions','close','tenant','Close: teller sessions'),
('teller_sessions.approve','teller_sessions','approve','tenant','Approve: teller sessions'),
('cash.view','cash','view','tenant','View: cash'),
('cash.transfer','cash','transfer','tenant','Transfer: cash'),
('cash.approve','cash','approve','tenant','Approve: cash'),
('cash.reverse','cash','reverse','tenant','Reverse: cash'),
('agents.view','agents','view','tenant','View: agents'),
('agents.create','agents','create','tenant','Create: agents'),
('agents.edit','agents','edit','tenant','Edit: agents'),
('agents.approve','agents','approve','tenant','Approve: agents'),
('agent_services.view','agent_services','view','tenant','View: agent services'),
('agent_services.create','agent_services','create','tenant','Create: agent services'),
('agent_settlements.view','agent_settlements','view','tenant','View: agent settlements'),
('agent_settlements.create','agent_settlements','create','tenant','Create: agent settlements'),
('agent_settlements.approve','agent_settlements','approve','tenant','Approve: agent settlements'),
('agent_settlements.reverse','agent_settlements','reverse','tenant','Reverse: agent settlements'),
('accounts.view','accounts','view','tenant','View: accounts'),
('accounts.create','accounts','create','tenant','Create: accounts'),
('accounts.edit','accounts','edit','tenant','Edit: accounts'),
('gl_mappings.view','gl_mappings','view','tenant','View: gl mappings'),
('gl_mappings.edit','gl_mappings','edit','tenant','Edit: gl mappings'),
('journals.view','journals','view','tenant','View: journals'),
('journals.create','journals','create','tenant','Create: journals'),
('journals.approve','journals','approve','tenant','Approve: journals'),
('journals.post','journals','post','tenant','Post: journals'),
('journals.reverse','journals','reverse','tenant','Reverse: journals'),
('journals.export','journals','export','tenant','Export: journals'),
('periods.view','periods','view','tenant','View: periods'),
('periods.create','periods','create','tenant','Create: periods'),
('periods.close','periods','close','tenant','Close: periods'),
('bank_accounts.view','bank_accounts','view','tenant','View: bank accounts'),
('bank_accounts.create','bank_accounts','create','tenant','Create: bank accounts'),
('bank_accounts.edit','bank_accounts','edit','tenant','Edit: bank accounts'),
('reconciliations.view','reconciliations','view','tenant','View: reconciliations'),
('reconciliations.create','reconciliations','create','tenant','Create: reconciliations'),
('reconciliations.approve','reconciliations','approve','tenant','Approve: reconciliations'),
('fixed_deposits.view','fixed_deposits','view','tenant','View: fixed deposits'),
('fixed_deposits.create','fixed_deposits','create','tenant','Create: fixed deposits'),
('fixed_deposits.edit','fixed_deposits','edit','tenant','Edit: fixed deposits'),
('fixed_deposits.approve','fixed_deposits','approve','tenant','Approve: fixed deposits'),
('fixed_deposits.break','fixed_deposits','break','tenant','Break: fixed deposits'),
('fixed_deposits.reverse','fixed_deposits','reverse','tenant','Reverse: fixed deposits'),
('fixed_deposits.export','fixed_deposits','export','tenant','Export: fixed deposits'),
('expenses.view','expenses','view','tenant','View: expenses'),
('expenses.create','expenses','create','tenant','Create: expenses'),
('expenses.approve','expenses','approve','tenant','Approve: expenses'),
('expenses.post','expenses','post','tenant','Post: expenses'),
('expenses.reverse','expenses','reverse','tenant','Reverse: expenses'),
('expenses.export','expenses','export','tenant','Export: expenses'),
('other_income.view','other_income','view','tenant','View: other income'),
('other_income.create','other_income','create','tenant','Create: other income'),
('other_income.approve','other_income','approve','tenant','Approve: other income'),
('other_income.post','other_income','post','tenant','Post: other income'),
('other_income.reverse','other_income','reverse','tenant','Reverse: other income'),
('budgets.view','budgets','view','tenant','View: budgets'),
('budgets.create','budgets','create','tenant','Create: budgets'),
('budgets.edit','budgets','edit','tenant','Edit: budgets'),
('budgets.approve','budgets','approve','tenant','Approve: budgets'),
('integrations.view','integrations','view','tenant','View: integrations'),
('integrations.edit','integrations','edit','tenant','Edit: integrations'),
('integrations.test','integrations','test','tenant','Test: integrations'),
('payments.view','payments','view','tenant','View: payments'),
('payments.create','payments','create','tenant','Create: payments'),
('payments.approve','payments','approve','tenant','Approve: payments'),
('payments.reconcile','payments','reconcile','tenant','Reconcile: payments'),
('payments.export','payments','export','tenant','Export: payments'),
('messages.view','messages','view','tenant','View: messages'),
('messages.create','messages','create','tenant','Create: messages'),
('messages.edit','messages','edit','tenant','Edit: messages'),
('messages.send','messages','send','tenant','Send: messages'),
('reports_customers.view','reports_customers','view','tenant','View: reports customers'),
('reports_customers.export','reports_customers','export','tenant','Export: reports customers'),
('reports_savings.view','reports_savings','view','tenant','View: reports savings'),
('reports_savings.export','reports_savings','export','tenant','Export: reports savings'),
('reports_loans.view','reports_loans','view','tenant','View: reports loans'),
('reports_loans.export','reports_loans','export','tenant','Export: reports loans'),
('reports_cash.view','reports_cash','view','tenant','View: reports cash'),
('reports_cash.export','reports_cash','export','tenant','Export: reports cash'),
('reports_financial.view','reports_financial','view','tenant','View: reports financial'),
('reports_financial.export','reports_financial','export','tenant','Export: reports financial');

INSERT INTO `platform_roles` (`code`,`name`,`description`) VALUES
('super_admin','Super Admin','Full platform administration'),
('platform_support','Platform Support','Tickets and approved support access'),
('platform_billing','Platform Billing','Plans, invoices and payments');

INSERT INTO `platform_role_permissions` (`platform_role_id`,`permission_id`)
SELECT r.id, p.id FROM `platform_roles` r JOIN `permissions` p ON p.code IN ('platform_dashboard.view','platform_tenants.view','platform_tenants.create','platform_tenants.edit','platform_tenants.activate','platform_tenants.suspend','platform_tenants.archive','platform_plans.view','platform_plans.create','platform_plans.edit','platform_subscriptions.view','platform_subscriptions.create','platform_subscriptions.edit','platform_billing.view','platform_billing.create','platform_billing.post','platform_billing.reverse','platform_billing.export','platform_admins.view','platform_admins.create','platform_admins.edit','platform_admins.suspend','platform_announcements.view','platform_announcements.create','platform_announcements.edit','platform_tickets.view','platform_tickets.edit','platform_support_access.view','platform_support_access.request','platform_settings.view','platform_settings.edit','platform_audit.view','platform_audit.export','platform_reports.view','platform_reports.export')
WHERE r.code = 'super_admin';

INSERT INTO `platform_role_permissions` (`platform_role_id`,`permission_id`)
SELECT r.id, p.id FROM `platform_roles` r JOIN `permissions` p ON p.code IN ('platform_dashboard.view','platform_tenants.view','platform_announcements.view','platform_tickets.view','platform_tickets.edit','platform_support_access.view','platform_support_access.request')
WHERE r.code = 'platform_support';

INSERT INTO `platform_role_permissions` (`platform_role_id`,`permission_id`)
SELECT r.id, p.id FROM `platform_roles` r JOIN `permissions` p ON p.code IN ('platform_dashboard.view','platform_tenants.view','platform_plans.view','platform_subscriptions.view','platform_subscriptions.create','platform_subscriptions.edit','platform_billing.view','platform_billing.create','platform_billing.post','platform_billing.reverse','platform_billing.export','platform_reports.view','platform_reports.export')
WHERE r.code = 'platform_billing';

INSERT INTO `role_templates` (`code`,`name`,`description`,`default_scope`) VALUES
('general_manager','General Manager','Customers, loan applications and approvals, accounting requests; manages areas, staff and settings','tenant'),
('accountant','Accountant','Customers, loan applications and approvals, accounts, journals, periods, statements, cash funding and reconciliation','tenant'),
('cashier','Officer','Customers, loan applications, guaranteed fund deposits, loan repayments, own PAR and deposit reconciliation','tenant');

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.scope = 'tenant' AND p.module NOT IN ('savings_products','savings_interest','susu_products','susu_accounts','susu_collections','susu_payouts','routes','remittances','fixed_deposits','agents','agent_services','agent_settlements')
 AND p.code NOT IN ('savings_accounts.create','savings_accounts.close','savings_transactions.withdraw','savings_transactions.transfer','savings_transactions.charge','teller_sessions.open','teller_sessions.close','loans.charge','loans.restructure','loans.write_off','cash.transfer','cash.reverse','expenses.create','expenses.post','expenses.reverse','other_income.create','other_income.post','other_income.reverse','budgets.create','budgets.edit','payments.create','journals.create','journals.post','journals.reverse')
WHERE r.code = 'general_manager';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','approvals.view','approvals.approve','customers.view','customers.create','customers.edit','kyc.view','kyc.upload','kyc.review','customer_notes.view','customer_notes.create','savings_accounts.view','savings_transactions.view','savings_transactions.deposit','savings_transactions.withdraw','loans.repay','loan_products.view','loan_applications.view','loan_applications.create','loan_applications.edit','loan_applications.assess','loan_applications.approve','loan_collateral.view','loan_collateral.create','loan_collateral.edit','loan_recovery.view','loan_recovery.create','loans.view','loans.approve','loans.disburse','loans.charge','loans.restructure','loans.write_off','loans.reverse','savings_transactions.reverse','tellers.view','teller_sessions.view','teller_sessions.approve','cash.view','cash.transfer','accounts.view','accounts.create','accounts.edit','gl_mappings.view','gl_mappings.edit','journals.view','journals.create','journals.approve','journals.post','journals.reverse','journals.export','periods.view','periods.create','periods.close','bank_accounts.view','bank_accounts.create','bank_accounts.edit','reconciliations.view','reconciliations.create','reconciliations.approve','expenses.view','expenses.create','expenses.post','expenses.reverse','expenses.export','other_income.view','other_income.create','other_income.post','other_income.reverse','budgets.view','budgets.create','budgets.edit','payments.view','payments.create','payments.reconcile','payments.export','deposit_checks.view','deposit_checks.create','reports_customers.view','customers.export','savings_accounts.export','savings_transactions.export','loan_applications.export','loans.export','reports_customers.export','reports_savings.view','reports_savings.export','reports_loans.view','reports_loans.export','reports_cash.view','reports_cash.export','reports_financial.view','reports_financial.export','support.view')
WHERE r.code = 'accountant';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','customers.create','customers.edit','kyc.view','kyc.upload','kyc.review','customer_notes.view','customer_notes.create','loan_products.view','loan_applications.view','loan_applications.create','loan_applications.edit','loan_applications.assess','loans.view','loans.repay','loans.disburse','loan_collateral.view','loan_collateral.create','loan_collateral.edit','loan_recovery.view','loan_recovery.create','savings_accounts.view','savings_transactions.view','savings_transactions.deposit','savings_transactions.withdraw','savings_transactions.reverse','loans.reverse','teller_sessions.view','teller_sessions.open','cash.view','payments.view','payments.create','deposit_checks.view','deposit_checks.create','reports_loans.view','reports_loans.export','support.view')
WHERE r.code = 'cashier';

-- Starter chart of accounts: an editable template that needs accountant review.

INSERT INTO `gl_account_templates` (`code`,`name`,`account_type`,`normal_side`,`parent_code`,`is_header`,`is_control`,`cash_flow_category`) VALUES
('1000','Assets','asset','debit',NULL,1,0,'none'),
('1100','Cash and bank','asset','debit','1000',1,0,'none'),
('1110','Vault cash','asset','debit','1100',0,1,'cash'),
('1120','Teller cash','asset','debit','1100',0,1,'cash'),
('1130','Collector cash','asset','debit','1100',0,1,'cash'),
('1140','Petty cash','asset','debit','1100',0,1,'cash'),
('1150','Bank accounts','asset','debit','1100',0,0,'cash'),
('1160','Payment provider settlement','asset','debit','1100',0,1,'cash'),
('1170','Agent balances receivable','asset','debit','1100',0,1,'operating'),
('1200','Loans to customers','asset','debit','1000',1,0,'none'),
('1210','Loan principal','asset','debit','1200',0,1,'operating'),
('1220','Loan interest receivable','asset','debit','1200',0,1,'operating'),
('1230','Loan fees receivable','asset','debit','1200',0,1,'operating'),
('1240','Loan penalties receivable','asset','debit','1200',0,1,'operating'),
('1290','Loan loss allowance','asset','credit','1200',0,1,'operating'),
('1300','Other assets','asset','debit','1000',1,0,'none'),
('1310','Accounts receivable','asset','debit','1300',0,0,'operating'),
('1320','Prepayments','asset','debit','1300',0,0,'operating'),
('1330','Cash shortage suspense','asset','debit','1300',0,1,'operating'),
('1340','Inter-branch clearing','asset','debit','1300',0,1,'operating'),
('1350','Transfers between accounts','asset','debit','1300',0,1,'operating'),
('1400','Property and equipment','asset','debit','1000',1,0,'none'),
('1410','Property and equipment at cost','asset','debit','1400',0,0,'investing'),
('1490','Accumulated depreciation','asset','credit','1400',0,0,'none'),
('2000','Liabilities','liability','credit',NULL,1,0,'none'),
('2100','Customer deposits','liability','credit','2000',1,0,'none'),
('2110','Customer savings','liability','credit','2100',0,1,'operating'),
('2115','Customer guaranteed fund','liability','credit','2100',0,1,'operating'),
('2120','Susu deposits','liability','credit','2100',0,1,'operating'),
('2130','Fixed deposits','liability','credit','2100',0,1,'operating'),
('2140','Savings interest payable','liability','credit','2100',0,1,'operating'),
('2150','Fixed deposit interest payable','liability','credit','2100',0,1,'operating'),
('2160','Loan overpayments','liability','credit','2100',0,1,'operating'),
('2200','Other liabilities','liability','credit','2000',1,0,'none'),
('2210','Accounts payable','liability','credit','2200',0,0,'operating'),
('2220','Accrued expenses','liability','credit','2200',0,0,'operating'),
('2230','Taxes payable','liability','credit','2200',0,0,'operating'),
('2240','Cash overage suspense','liability','credit','2200',0,1,'operating'),
('2250','Agent wallet balances','liability','credit','2200',0,1,'operating'),
('2260','Agent commission payable','liability','credit','2200',0,1,'operating'),
('2270','Unidentified receipts','liability','credit','2200',0,1,'operating'),
('2300','Borrowings','liability','credit','2000',0,0,'financing'),
('3000','Equity','equity','credit',NULL,1,0,'none'),
('3100','Share capital','equity','credit','3000',0,0,'financing'),
('3200','Retained earnings','equity','credit','3000',0,0,'none'),
('3300','Statutory and other reserves','equity','credit','3000',0,0,'none'),
('3900','Opening balance equity','equity','credit','3000',0,0,'none'),
('4000','Income','income','credit',NULL,1,0,'none'),
('4110','Loan interest income','income','credit','4000',0,0,'operating'),
('4120','Loan fee income','income','credit','4000',0,0,'operating'),
('4130','Loan penalty income','income','credit','4000',0,0,'operating'),
('4140','Loan recovery income','income','credit','4000',0,0,'operating'),
('4210','Savings fee income','income','credit','4000',0,0,'operating'),
('4220','Susu commission income','income','credit','4000',0,0,'operating'),
('4230','Fixed deposit penalty income','income','credit','4000',0,0,'operating'),
('4900','Other income','income','credit','4000',0,0,'operating'),
('5000','Expenses','expense','debit',NULL,1,0,'none'),
('5110','Savings interest expense','expense','debit','5000',0,0,'operating'),
('5120','Fixed deposit interest expense','expense','debit','5000',0,0,'operating'),
('5130','Agent commission expense','expense','debit','5000',0,0,'operating'),
('5140','Payment provider charges','expense','debit','5000',0,0,'operating'),
('5210','Loan impairment expense','expense','debit','5000',0,0,'none'),
('5310','Staff costs','expense','debit','5000',0,0,'operating'),
('5320','Rent and utilities','expense','debit','5000',0,0,'operating'),
('5330','Office and administration','expense','debit','5000',0,0,'operating'),
('5340','Transport and field operations','expense','debit','5000',0,0,'operating'),
('5350','Depreciation','expense','debit','5000',0,0,'none'),
('5360','Cash shortages written off','expense','debit','5000',0,0,'operating'),
('5900','Other expenses','expense','debit','5000',0,0,'operating');

INSERT INTO `gl_mapping_keys` (`mapping_key`,`description`,`expected_type`,`default_template_id`) VALUES
('cash.vault','Vault cash','asset',(SELECT id FROM gl_account_templates WHERE code = '1110')),
('cash.till','Teller cash','asset',(SELECT id FROM gl_account_templates WHERE code = '1120')),
('cash.collector','Collector cash','asset',(SELECT id FROM gl_account_templates WHERE code = '1130')),
('cash.petty','Petty cash','asset',(SELECT id FROM gl_account_templates WHERE code = '1140')),
('cash.shortage','Cash shortage suspense','asset',(SELECT id FROM gl_account_templates WHERE code = '1330')),
('cash.overage','Cash overage suspense','liability',(SELECT id FROM gl_account_templates WHERE code = '2240')),
('cash.shortage_expense','Cash shortages written off','expense',(SELECT id FROM gl_account_templates WHERE code = '5360')),
('bank.default','Bank accounts','asset',(SELECT id FROM gl_account_templates WHERE code = '1150')),
('provider.settlement','Payment provider settlement','asset',(SELECT id FROM gl_account_templates WHERE code = '1160')),
('provider.charges','Payment provider charges','expense',(SELECT id FROM gl_account_templates WHERE code = '5140')),
('provider.unidentified','Unidentified receipts','liability',(SELECT id FROM gl_account_templates WHERE code = '2270')),
('branch.clearing','Inter-branch clearing','asset',(SELECT id FROM gl_account_templates WHERE code = '1340')),
('transfer.clearing','Transfers between accounts','asset',(SELECT id FROM gl_account_templates WHERE code = '1350')),
('savings.control','Customer savings','liability',(SELECT id FROM gl_account_templates WHERE code = '2110')),
('savings.interest_expense','Savings interest expense','expense',(SELECT id FROM gl_account_templates WHERE code = '5110')),
('savings.interest_payable','Savings interest payable','liability',(SELECT id FROM gl_account_templates WHERE code = '2140')),
('savings.fee_income','Savings fee income','income',(SELECT id FROM gl_account_templates WHERE code = '4210')),
('susu.control','Susu deposits','liability',(SELECT id FROM gl_account_templates WHERE code = '2120')),
('susu.commission_income','Susu commission income','income',(SELECT id FROM gl_account_templates WHERE code = '4220')),
('loan.principal','Loan principal','asset',(SELECT id FROM gl_account_templates WHERE code = '1210')),
('loan.interest_receivable','Loan interest receivable','asset',(SELECT id FROM gl_account_templates WHERE code = '1220')),
('loan.fees_receivable','Loan fees receivable','asset',(SELECT id FROM gl_account_templates WHERE code = '1230')),
('loan.penalty_receivable','Loan penalties receivable','asset',(SELECT id FROM gl_account_templates WHERE code = '1240')),
('loan.interest_income','Loan interest income','income',(SELECT id FROM gl_account_templates WHERE code = '4110')),
('loan.fee_income','Loan fee income','income',(SELECT id FROM gl_account_templates WHERE code = '4120')),
('loan.penalty_income','Loan penalty income','income',(SELECT id FROM gl_account_templates WHERE code = '4130')),
('loan.recovery_income','Loan recovery income','income',(SELECT id FROM gl_account_templates WHERE code = '4140')),
('loan.overpayment','Loan overpayments','liability',(SELECT id FROM gl_account_templates WHERE code = '2160')),
('loan.allowance','Loan loss allowance','asset',(SELECT id FROM gl_account_templates WHERE code = '1290')),
('loan.impairment_expense','Loan impairment expense','expense',(SELECT id FROM gl_account_templates WHERE code = '5210')),
('fixed_deposit.control','Fixed deposits','liability',(SELECT id FROM gl_account_templates WHERE code = '2130')),
('fixed_deposit.interest_expense','Fixed deposit interest expense','expense',(SELECT id FROM gl_account_templates WHERE code = '5120')),
('fixed_deposit.interest_payable','Fixed deposit interest payable','liability',(SELECT id FROM gl_account_templates WHERE code = '2150')),
('fixed_deposit.penalty_income','Fixed deposit penalty income','income',(SELECT id FROM gl_account_templates WHERE code = '4230')),
('agent.receivable','Agent balances receivable','asset',(SELECT id FROM gl_account_templates WHERE code = '1170')),
('agent.wallet','Agent wallet balances','liability',(SELECT id FROM gl_account_templates WHERE code = '2250')),
('agent.commission_expense','Agent commission expense','expense',(SELECT id FROM gl_account_templates WHERE code = '5130')),
('agent.commission_payable','Agent commission payable','liability',(SELECT id FROM gl_account_templates WHERE code = '2260')),
('expense.payable','Accounts payable','liability',(SELECT id FROM gl_account_templates WHERE code = '2210')),
('expense.tax','Taxes payable','liability',(SELECT id FROM gl_account_templates WHERE code = '2230')),
('income.other','Other income','income',(SELECT id FROM gl_account_templates WHERE code = '4900')),
('equity.retained_earnings','Retained earnings','equity',(SELECT id FROM gl_account_templates WHERE code = '3200')),
('equity.opening_balance','Opening balance equity','equity',(SELECT id FROM gl_account_templates WHERE code = '3900'));

-- Plans are inactive and have no price until the owner sets them (question Q17).

INSERT INTO `subscription_plans` (`code`,`name`,`description`,`currency`,`is_active`,`sort_order`) VALUES
('starter','Starter','Set prices and limits before activating','GHS',0,1),
('professional','Professional','Set prices and limits before activating','GHS',0,2),
('business','Business','Set prices and limits before activating','GHS',0,3),
('enterprise','Enterprise','Set prices and limits before activating','GHS',0,4);

-- Providers are inactive until credentials and merchant approval exist. SMS is offered from the start, because each institution enters its own key.

INSERT INTO `payment_providers` (`code`,`name`,`category`,`is_active`) VALUES
('mtn_momo','MTN Mobile Money','mobile_money',0),
('telecel_cash','Telecel Cash','mobile_money',0),
('at_money','AT Money','mobile_money',0),
('paystack','Paystack','card_gateway',0),
('bank_manual','Bank transfer','bank',0),
('sms_http','HTTP SMS gateway','sms',1),
('smtp','SMTP email','email',0);

INSERT INTO `platform_settings` (`setting_key`,`setting_value`,`description`) VALUES
('platform_name','KUDIX MICRO BANKING','Product name'),
('default_country','GH','Default for new tenants'),
('default_currency','GHS','Default for new tenants'),
('default_timezone','Africa/Accra','Default for new tenants'),
('default_locale','en-GH','Default for new tenants'),
('default_date_format','d/m/Y','Default for new tenants'),
('upload_max_bytes','5242880','Largest permitted upload in bytes'),
('maintenance_mode','0','1 blocks tenant sign-in');

-- Written last: its presence means the import finished.

INSERT INTO `schema_versions` (`version`,`description`) VALUES
('1.0.0','Initial complete schema'),
('1.1.0','PIN for phone banking'),
('1.2.0','Emails to institutions and staff birthdays'),
('1.3.0','Guaranteed fund, areas, guarantors and deposit reconciliation'),
('1.3.1','Call over report: what each officer sent to the bank'),
('1.3.2','Cash that officers take to the bank, with the slip for the accountant'),
('1.3.3','Bank slips show guaranteed fund and loan repayments, to compare with the entries of the day'),
('1.3.4','Customer balances reconciled with their cards; the accountant approves loans too'),
('1.3.5','Collections in cash only, by the officer or agent of the area; everyone approves KYC'),
('1.3.6','Missing cash of an officer, accepted by the General Manager with a reason'),
('1.3.7','No online access for customers; customers get an SMS on their birthday only'),
('1.3.8','The guarantee fund is called guaranteed fund'),
('1.4.0','Loans to groups with a loan for each member; fee paid before a loan is applied for; transfer of wrong entries by the General Manager'),
('1.5.0','SMS set up once by the Super Admin, sent under the name of each institution'),
('1.6.0','Treasury: cash transfers with approval, sending and receipt, bank slips, counts of vaults and tills, and investigation of cash differences'),
('1.7.0','Loans paid out: place the money came from, bank reference, officer in charge and who received it; the role Cashier is called Officer'),
('1.7.1','The General Manager and the accountant take deposits too; tills close with the business day; a reversal can bring cash back from the vault');
