#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,1,0)
void ndpi_nf_ct_destroy(struct nf_conntrack *nfct)
{
	struct nf_conn *ct = (struct nf_conn *)nfct;
	ndpi_conntrack_destroy_ptr notify;

	WARN_ON(refcount_read(&nfct->use) != 0);

	rcu_read_lock();
	notify = rcu_dereference(nf_conntrack_destroy_cb);
	if (notify) {
		notify(nfct);
	}
	rcu_read_unlock();

	if (unlikely(nf_ct_is_template(ct))) {
		nf_ct_tmpl_free(ct);
		return;
	}

	if (unlikely(nf_ct_protonum(ct) == IPPROTO_GRE)) {
		//destroy_gre_conntrack(ct);
#ifdef CONFIG_NF_CT_PROTO_GRE
		struct nf_conn *master = ct->master;
		/* 5.10-5.15, 6.1- 6.12, 7.1- */
#if ( (LINUX_VERSION_CODE >= KERNEL_VERSION(5,10,0) && LINUX_VERSION_CODE <= KERNEL_VERSION(5,15,0)) || \
      (LINUX_VERSION_CODE >= KERNEL_VERSION(6,1,0)  && LINUX_VERSION_CODE <= KERNEL_VERSION(6,12,0)) || \
       LINUX_VERSION_CODE >= KERNEL_VERSION(7,1,0))
		struct nf_conn_help *help;

		if (master) {

		    help = nfct_help(master);
		    if (help) {
			struct nf_conntrack_helper *helper;

			rcu_read_lock();
			helper = rcu_dereference(help->helper);
			/* Only pptp helper has a destroy callback. */
			if (helper && helper->destroy)
				nf_ct_gre_keymap_destroy(master);

			rcu_read_unlock();
		    }
		}
#else
		/* 5.1-5.9, 5.16-6.0 , 6.13-7.0 */
		if (master)
			nf_ct_gre_keymap_destroy(master);
#endif
#endif
	}

	/* Expectations will have been removed in clean_from_lists,
	 * except TFTP can create an expectation on the first packet,
	 * before connection is in the list, so we need to clean here,
	 * too.
	 */
	nf_ct_remove_expectations(ct);

	if (ct->master)
		nf_ct_put(ct->master);

	nf_conntrack_free(ct);
}
#else
	#error kernel version is not supported
#endif
