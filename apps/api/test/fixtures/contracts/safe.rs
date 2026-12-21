#![no_std]
use soroban_sdk::{contract, contracterror, contractimpl, contracttype, panic_with_error, Address, Env, BytesN};

#[contracterror]
#[derive(Copy, Clone)]
pub enum Error {
    AlreadyInitialized = 1,
    InvalidAmount = 2,
    Overflow = 3,
}

#[contracttype]
pub enum DataKey {
    Admin,
    Balance(Address),
}

fn require_admin(env: &Env) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap_or_else(|| panic_with_error!(env, Error::AlreadyInitialized));
    admin.require_auth();
}

fn check_nonnegative_amount(env: &Env, amount: i128) {
    if amount < 0 {
        panic_with_error!(env, Error::InvalidAmount);
    }
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(&env, Error::AlreadyInitialized);
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        require_admin(&env);
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        require_admin(&env);
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    pub fn deposit(env: Env, user: Address, amount: i128) {
        user.require_auth();
        check_nonnegative_amount(&env, amount);
        let key = DataKey::Balance(user.clone());
        let balance: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let updated = balance.checked_add(amount).unwrap_or_else(|| panic_with_error!(&env, Error::Overflow));
        env.storage().persistent().set(&key, &updated);
        env.storage().persistent().extend_ttl(&key, 1000, 100000);
    }

    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage().persistent().get(&DataKey::Balance(user)).unwrap_or(0)
    }
}
