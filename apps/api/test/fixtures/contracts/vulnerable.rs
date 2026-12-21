#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env, BytesN, Vec};

#[contracttype]
pub enum DataKey {
    Admin,
    Balance(Address),
    Members,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    pub fn deposit(env: Env, user: Address, amount: i128) {
        let key = DataKey::Balance(user.clone());
        let balance: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(balance + amount));
    }

    pub fn withdraw_to(env: Env, from: Address, to: Address, token: Address, amount: i128) {
        to.require_auth();
        if amount <= 0 { panic!("bad amount"); }
        let client = token::Client::new(&env, &token);
        client.transfer(&env.current_contract_address(), &to, &amount);
        let key = DataKey::Balance(from.clone());
        let balance: i128 = env.storage().persistent().get(&key).unwrap();
        env.storage().persistent().set(&key, &(balance - amount));
    }

    pub fn payout_all(env: Env, amount: i128) -> u32 {
        let members: Vec<Address> = env.storage().instance().get(&DataKey::Members).unwrap();
        let mut n = 0;
        for m in members.iter() {
            let _ = m;
            n += 1;
        }
        if amount < 0 { panic!("negative"); }
        amount as u32
    }
}
