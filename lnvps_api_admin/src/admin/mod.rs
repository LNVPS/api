use axum::Router;
use axum::extract::FromRef;
use lnvps_api_common::{
    ExchangeRateService, RedisWorkFeedback, VatClient, VmStateCache, WorkCommander,
};
use lnvps_db::LNVpsDb;
use std::sync::Arc;

mod abuse;
mod access_policies;
mod activity;
mod agent;
mod apps;
mod audit_log;
mod auth;
mod bulk_message;
mod capabilities;
pub mod chain;
mod companies;
mod cost_plans;
mod costs;
mod credit;
mod credit_rebook;
mod custom_pricing;
mod custom_templates;
mod discounts;
mod dns_servers;
mod docs;
mod hosts;
mod ip_orders;
mod ip_providers;
mod ip_ranges;
mod ip_space;
mod ip_waits;
mod marketplace;
mod model;
mod passkeys;
mod payment_methods;
mod referrals;
mod regions;
mod reports;
mod roles;
mod routers;
mod sanctions;
pub(crate) mod scruple;
mod subscriptions;
mod swap_orders;
#[cfg(test)]
mod test_support;
mod tunnel_pools;
mod user_payment_methods;
mod users;
mod vm_addon_prices;
mod vm_ip_assignments;
mod vm_os_images;
mod vm_templates;
mod vms;
mod vpn_services;
mod vpn_subscriptions;
mod websocket;

#[derive(Clone, FromRef)]
pub(crate) struct RouterState {
    pub db: Arc<dyn LNVpsDb>,
    /// How the admin API calls a marketplace node. `None` in a deployment that
    /// runs no marketplace, where the node endpoints answer with that reason
    /// rather than with a key nobody configured.
    pub node_control: Option<lnvps_api_common::node_control::NodeControl>,
    pub work_commander: Arc<dyn WorkCommander>,
    pub feedback: Option<RedisWorkFeedback>,
    pub vm_state_cache: VmStateCache,
    pub exchange: Arc<dyn ExchangeRateService>,
    /// EU VAT rate table, shared with the refresh task. Starts empty, so a
    /// caller that reports a rate must check [`VatClient::rate_count`] before
    /// presenting 0% as a determination rather than as "not loaded yet".
    pub vat: VatClient,
    pub chain: Option<Arc<dyn chain::ChainOutputLookup>>,
}

pub fn admin_router(
    db: Arc<dyn LNVpsDb>,
    work_commander: Arc<dyn WorkCommander>,
    vm_state_cache: VmStateCache,
    exchange: Arc<dyn ExchangeRateService>,
    feedback: Option<RedisWorkFeedback>,
    node_control: Option<lnvps_api_common::node_control::NodeControl>,
    vat: VatClient,
    chain: Option<Arc<dyn chain::ChainOutputLookup>>,
) -> Router {
    Router::new()
        .merge(docs::router())
        .merge(capabilities::router())
        .merge(activity::router())
        .merge(users::router())
        .merge(agent::router())
        .merge(audit_log::router())
        .merge(passkeys::router())
        .merge(bulk_message::router())
        .merge(vms::router())
        .merge(hosts::router())
        .merge(regions::router())
        .merge(roles::router())
        .merge(vm_os_images::router())
        .merge(vm_templates::router())
        .merge(companies::router())
        .merge(abuse::router())
        .merge(sanctions::router())
        .merge(credit::router())
        .merge(credit_rebook::router())
        .merge(swap_orders::router())
        .merge(cost_plans::router())
        .merge(costs::router())
        .merge(custom_pricing::router())
        .merge(custom_templates::router())
        .merge(ip_ranges::router())
        .merge(ip_space::router())
        .merge(access_policies::router())
        .merge(routers::router())
        .merge(discounts::router())
        .merge(dns_servers::router())
        .merge(vm_ip_assignments::router())
        .merge(subscriptions::router())
        .merge(referrals::router())
        .merge(marketplace::router())
        .merge(tunnel_pools::router())
        .merge(vm_addon_prices::router())
        .merge(ip_orders::router())
        .merge(ip_providers::router())
        .merge(ip_waits::router())
        .merge(vpn_services::router())
        .merge(vpn_subscriptions::router())
        .merge(apps::router())
        .merge(reports::router())
        .merge(websocket::router())
        .merge(payment_methods::router())
        .merge(scruple::router())
        .merge(user_payment_methods::router())
        .with_state(RouterState {
            node_control,
            db,
            work_commander,
            vm_state_cache,
            feedback,
            exchange,
            vat,
            chain,
        })
}
